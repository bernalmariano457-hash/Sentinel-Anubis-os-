from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from modules.integrity.hash_chain import (
    CHUNK_SIZE,
    GENESIS_HASH,
    BlockStatus,
    ChainBlock,
    ChainFileError,
    ChainTamperedError,
    HashChainLogger,
    VerificationResult,
)


def _logger(tmp_path, **kwargs):
    return HashChainLogger(tmp_path / "chain.json", **kwargs)


def _evidence(tmp_path, name, content=b"contenido de evidencia"):
    p = tmp_path / name
    p.write_bytes(content)
    return p


class TestChainBlock:
    def test_to_dict_returns_all_fields(self):
        block = ChainBlock(
            index=0,
            previous_hash=GENESIS_HASH,
            file_path="a.bin",
            file_hash="h",
            file_size_bytes=10,
            timestamp="t",
            block_hash="bh",
        )
        assert block.to_dict() == {
            "index": 0,
            "previous_hash": GENESIS_HASH,
            "file_path": "a.bin",
            "file_hash": "h",
            "file_size_bytes": 10,
            "timestamp": "t",
            "block_hash": "bh",
            "metadata": {},
        }

    def test_from_dict_valid_data(self):
        data = {
            "index": 1,
            "previous_hash": "p",
            "file_path": "a.bin",
            "file_hash": "h",
            "file_size_bytes": 10,
            "timestamp": "t",
            "block_hash": "bh",
            "metadata": {"k": "v"},
        }
        block = ChainBlock.from_dict(data)
        assert block.index == 1
        assert block.metadata == {"k": "v"}

    def test_from_dict_missing_metadata_defaults_to_empty(self):
        data = {
            "index": 0,
            "previous_hash": "p",
            "file_path": "a",
            "file_hash": "h",
            "file_size_bytes": 1,
            "timestamp": "t",
            "block_hash": "bh",
        }
        assert ChainBlock.from_dict(data).metadata == {}

    def test_from_dict_metadata_none_defaults_to_empty(self):
        data = {
            "index": 0,
            "previous_hash": "p",
            "file_path": "a",
            "file_hash": "h",
            "file_size_bytes": 1,
            "timestamp": "t",
            "block_hash": "bh",
            "metadata": None,
        }
        assert ChainBlock.from_dict(data).metadata == {}

    def test_from_dict_missing_required_key_raises_chaintamperederror(self):
        with pytest.raises(ChainTamperedError):
            ChainBlock.from_dict({"index": 0})

    def test_from_dict_unconvertible_value_raises_chaintamperederror(self):
        data = {
            "index": "no-es-un-numero",
            "previous_hash": "p",
            "file_path": "a",
            "file_hash": "h",
            "file_size_bytes": 1,
            "timestamp": "t",
            "block_hash": "bh",
        }
        with pytest.raises(ChainTamperedError):
            ChainBlock.from_dict(data)


class TestVerificationResult:
    def test_to_dict_includes_failures_and_flags(self):
        result = VerificationResult(
            is_valid=False,
            total_blocks=2,
            verified_blocks=1,
            first_failure_index=1,
            failures=[{"index": 1}],
        )
        d = result.to_dict()
        assert d["is_valid"] is False
        assert d["failures"] == [{"index": 1}]
        assert "verified_at" in d


class TestHashChainLoggerInit:
    def test_rejects_unsupported_hash_algorithm(self, tmp_path):
        with pytest.raises(ValueError):
            HashChainLogger(tmp_path / "chain.json", hash_algorithm="no-existe")

    def test_creates_parent_directory(self, tmp_path):
        chain_path = tmp_path / "sub" / "dir" / "chain.json"
        HashChainLogger(chain_path)
        assert chain_path.parent.is_dir()

    def test_initializes_empty_chain_file(self, tmp_path):
        logger = _logger(tmp_path)
        assert json.loads(logger.chain_file_path.read_text()) == []

    def test_does_not_reinitialize_existing_chain_file(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        HashChainLogger(logger.chain_file_path)
        assert len(logger.load_chain()) == 1

    def test_mkdir_failure_raises_chainfileerror(self, tmp_path):
        blocker = tmp_path / "blocker"
        blocker.write_text("soy un archivo, no un directorio")
        with pytest.raises(ChainFileError):
            HashChainLogger(blocker / "subdir" / "chain.json")

    def test_initialize_chain_file_write_failure_raises_chainfileerror(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "modules.integrity.hash_chain.json.dump",
            MagicMock(side_effect=OSError("disco lleno")),
        )
        with pytest.raises(ChainFileError):
            HashChainLogger(tmp_path / "chain.json")


class TestComputeFileHash:
    def test_raises_filenotfounderror_for_missing_file(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            HashChainLogger.compute_file_hash(tmp_path / "no_existe.bin")

    def test_raises_filenotfounderror_for_directory(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            HashChainLogger.compute_file_hash(tmp_path)

    def test_matches_hashlib_for_small_content(self, tmp_path):
        p = _evidence(tmp_path, "a.bin", b"hola mundo")
        expected = hashlib.sha256(b"hola mundo").hexdigest()
        assert HashChainLogger.compute_file_hash(p) == expected

    def test_matches_hashlib_across_multiple_chunks(self, tmp_path):
        data = b"x" * (CHUNK_SIZE + 100)
        p = _evidence(tmp_path, "grande.bin", data)
        expected = hashlib.sha256(data).hexdigest()
        assert HashChainLogger.compute_file_hash(p) == expected

    def test_supports_custom_algorithm(self, tmp_path):
        p = _evidence(tmp_path, "a.bin", b"datos")
        expected = hashlib.sha1(b"datos").hexdigest()
        assert HashChainLogger.compute_file_hash(p, algorithm="sha1") == expected

    def test_read_failure_raises_chainfileerror(self, tmp_path, monkeypatch):
        p = _evidence(tmp_path, "a.bin")
        monkeypatch.setattr(Path, "open", MagicMock(side_effect=OSError("io error")))
        with pytest.raises(ChainFileError):
            HashChainLogger.compute_file_hash(p)


class TestComputeBlockHash:
    def test_deterministic_for_same_inputs(self, tmp_path):
        logger = _logger(tmp_path)
        a = logger._compute_block_hash("p", "f", "t")
        b = logger._compute_block_hash("p", "f", "t")
        assert a == b

    def test_differs_when_any_input_changes(self, tmp_path):
        logger = _logger(tmp_path)
        base = logger._compute_block_hash("p", "f", "t")
        assert logger._compute_block_hash("p2", "f", "t") != base
        assert logger._compute_block_hash("p", "f2", "t") != base
        assert logger._compute_block_hash("p", "f", "t2") != base


class TestReadAndLoadChain:
    def test_load_chain_empty_returns_empty_list(self, tmp_path):
        assert _logger(tmp_path).load_chain() == []

    def test_load_chain_returns_sealed_blocks(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        chain = logger.load_chain()
        assert len(chain) == 1
        assert isinstance(chain[0], ChainBlock)

    def test_whitespace_only_file_is_treated_as_empty(self, tmp_path):
        logger = _logger(tmp_path)
        logger.chain_file_path.write_text("   \n  ")
        assert logger.load_chain() == []

    def test_invalid_json_raises_chaintamperederror(self, tmp_path):
        logger = _logger(tmp_path)
        logger.chain_file_path.write_text("{not valid json")
        with pytest.raises(ChainTamperedError):
            logger.load_chain()

    def test_json_root_not_a_list_raises_chaintamperederror(self, tmp_path):
        logger = _logger(tmp_path)
        logger.chain_file_path.write_text(json.dumps({"no": "es una lista"}))
        with pytest.raises(ChainTamperedError):
            logger.load_chain()

    def test_malformed_block_in_list_raises_chaintamperederror(self, tmp_path):
        logger = _logger(tmp_path)
        logger.chain_file_path.write_text(json.dumps([{"index": 0}]))
        with pytest.raises(ChainTamperedError):
            logger.load_chain()

    def test_unreadable_file_raises_chainfileerror(self, tmp_path):
        logger = _logger(tmp_path)
        logger.chain_file_path.unlink()
        with pytest.raises(ChainFileError):
            logger.load_chain()

    def test_get_last_block_empty_chain_returns_none(self, tmp_path):
        assert _logger(tmp_path).get_last_block() is None

    def test_get_last_block_returns_most_recent(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        second = logger.seal_evidence(_evidence(tmp_path, "b.bin"))
        assert logger.get_last_block() == second


class TestSealEvidence:
    def test_raises_filenotfounderror_for_missing_evidence(self, tmp_path):
        logger = _logger(tmp_path)
        with pytest.raises(FileNotFoundError):
            logger.seal_evidence(tmp_path / "no_existe.bin")

    def test_first_block_links_to_genesis(self, tmp_path):
        logger = _logger(tmp_path)
        block = logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        assert block.index == 0
        assert block.previous_hash == GENESIS_HASH

    def test_second_block_links_to_first(self, tmp_path):
        logger = _logger(tmp_path)
        first = logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        second = logger.seal_evidence(_evidence(tmp_path, "b.bin"))
        assert second.index == 1
        assert second.previous_hash == first.block_hash

    def test_records_correct_file_size(self, tmp_path):
        logger = _logger(tmp_path)
        p = _evidence(tmp_path, "a.bin", b"1234567890")
        block = logger.seal_evidence(p)
        assert block.file_size_bytes == 10

    def test_metadata_is_persisted(self, tmp_path):
        logger = _logger(tmp_path)
        block = logger.seal_evidence(_evidence(tmp_path, "a.bin"), metadata={"caso": "42"})
        assert block.metadata == {"caso": "42"}
        assert logger.load_chain()[0].metadata == {"caso": "42"}

    def test_metadata_none_defaults_to_empty_dict(self, tmp_path):
        logger = _logger(tmp_path)
        block = logger.seal_evidence(_evidence(tmp_path, "a.bin"), metadata=None)
        assert block.metadata == {}

    def test_concurrent_seals_produce_unbroken_sequential_chain(self, tmp_path):
        logger = _logger(tmp_path)
        n_threads = 8
        for i in range(n_threads):
            _evidence(tmp_path, f"ev_{i}.bin", f"contenido {i}".encode())

        def _seal(i):
            logger.seal_evidence(tmp_path / f"ev_{i}.bin")

        threads = [threading.Thread(target=_seal, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        chain = logger.load_chain()
        assert len(chain) == n_threads
        assert [b.index for b in chain] == list(range(n_threads))
        result = logger.verify_chain()
        assert result.is_valid is True
        assert result.verified_blocks == n_threads


class TestAppendBlockFailures:
    def test_os_replace_failure_raises_chainfileerror_and_cleans_tmp(self, tmp_path, monkeypatch):
        logger = _logger(tmp_path)
        monkeypatch.setattr(
            "modules.integrity.hash_chain.os.replace",
            MagicMock(side_effect=OSError("fallo al reemplazar")),
        )
        with pytest.raises(ChainFileError):
            logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        tmp_file = logger.chain_file_path.with_suffix(logger.chain_file_path.suffix + ".tmp")
        assert not tmp_file.exists()

    def test_os_replace_failure_skips_cleanup_when_tmp_file_absent(self, tmp_path, monkeypatch):
        logger = _logger(tmp_path)
        monkeypatch.setattr(
            "modules.integrity.hash_chain.os.replace",
            MagicMock(side_effect=OSError("fallo al reemplazar")),
        )
        monkeypatch.setattr(Path, "exists", MagicMock(return_value=False))
        with pytest.raises(ChainFileError):
            logger.seal_evidence(_evidence(tmp_path, "a.bin"))

    def test_os_replace_failure_survives_cleanup_also_failing(self, tmp_path, monkeypatch):
        logger = _logger(tmp_path)
        monkeypatch.setattr(
            "modules.integrity.hash_chain.os.replace",
            MagicMock(side_effect=OSError("fallo al reemplazar")),
        )
        monkeypatch.setattr(Path, "unlink", MagicMock(side_effect=OSError("no se pudo borrar")))
        with pytest.raises(ChainFileError):
            logger.seal_evidence(_evidence(tmp_path, "a.bin"))


class TestVerifyChain:
    def test_empty_chain_is_valid(self, tmp_path):
        result = _logger(tmp_path).verify_chain()
        assert result.is_valid is True
        assert result.total_blocks == 0
        assert result.verified_blocks == 0
        assert result.first_failure_index is None
        assert result.failures == []

    def test_untampered_chain_is_fully_valid(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        logger.seal_evidence(_evidence(tmp_path, "b.bin"))
        result = logger.verify_chain()
        assert result.is_valid is True
        assert result.verified_blocks == 2
        assert result.failures == []

    def test_corrupted_chain_file_reports_chain_broken(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        logger.chain_file_path.write_text("{not valid json")
        result = logger.verify_chain()
        assert result.is_valid is False
        assert result.first_failure_index == 0
        assert result.failures[0]["status"] == BlockStatus.CHAIN_BROKEN.value
        assert result.failures[0]["index"] is None

    def test_index_out_of_sequence_reports_chain_broken(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        logger.seal_evidence(_evidence(tmp_path, "b.bin"))
        raw = json.loads(logger.chain_file_path.read_text())
        raw[1]["index"] = 5
        logger.chain_file_path.write_text(json.dumps(raw))
        result = logger.verify_chain(check_evidence_files=False)
        assert result.is_valid is False
        assert result.failures[0]["status"] == BlockStatus.CHAIN_BROKEN.value
        assert "fuera de secuencia" in result.failures[0]["reasons"][0]

    def test_previous_hash_mismatch_reports_chain_broken(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        logger.seal_evidence(_evidence(tmp_path, "b.bin"))
        raw = json.loads(logger.chain_file_path.read_text())
        raw[1]["previous_hash"] = "0" * 64
        logger.chain_file_path.write_text(json.dumps(raw))
        result = logger.verify_chain(check_evidence_files=False)
        assert result.is_valid is False
        assert result.failures[0]["status"] == BlockStatus.CHAIN_BROKEN.value

    def test_tampered_block_fields_report_hash_mismatch(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        raw = json.loads(logger.chain_file_path.read_text())
        raw[0]["file_hash"] = "f" * 64
        logger.chain_file_path.write_text(json.dumps(raw))
        result = logger.verify_chain(check_evidence_files=False)
        assert result.is_valid is False
        assert result.failures[0]["status"] == BlockStatus.HASH_MISMATCH.value

    def test_missing_evidence_file_reports_evidence_missing(self, tmp_path):
        logger = _logger(tmp_path)
        p = _evidence(tmp_path, "a.bin")
        logger.seal_evidence(p)
        p.unlink()
        result = logger.verify_chain()
        assert result.is_valid is False
        assert result.failures[0]["status"] == BlockStatus.EVIDENCE_MISSING.value

    def test_tampered_evidence_file_reports_evidence_tampered(self, tmp_path):
        logger = _logger(tmp_path)
        p = _evidence(tmp_path, "a.bin")
        logger.seal_evidence(p)
        p.write_bytes(b"contenido alterado")
        result = logger.verify_chain()
        assert result.is_valid is False
        assert result.failures[0]["status"] == BlockStatus.EVIDENCE_TAMPERED.value

    def test_check_evidence_files_false_skips_evidence_validation(self, tmp_path):
        logger = _logger(tmp_path)
        p = _evidence(tmp_path, "a.bin")
        logger.seal_evidence(p)
        p.unlink()
        result = logger.verify_chain(check_evidence_files=False)
        assert result.is_valid is True

    def test_unreadable_evidence_file_reports_evidence_missing(self, tmp_path, monkeypatch):
        logger = _logger(tmp_path)
        p = _evidence(tmp_path, "a.bin")
        logger.seal_evidence(p)
        monkeypatch.setattr(
            "modules.integrity.hash_chain.HashChainLogger.compute_file_hash",
            staticmethod(MagicMock(side_effect=ChainFileError("no se pudo leer"))),
        )
        result = logger.verify_chain()
        assert result.is_valid is False
        assert result.failures[0]["status"] == BlockStatus.EVIDENCE_MISSING.value
        assert "no fue posible leer" in result.failures[0]["reasons"][0].lower()

    def test_hash_mismatch_status_is_not_overwritten_by_evidence_tampered(self, tmp_path):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        raw = json.loads(logger.chain_file_path.read_text())
        raw[0]["file_hash"] = "f" * 64
        logger.chain_file_path.write_text(json.dumps(raw))
        result = logger.verify_chain(check_evidence_files=True)
        assert result.failures[0]["status"] == BlockStatus.HASH_MISMATCH.value

    def test_chain_broken_status_is_not_overwritten_by_unreadable_evidence(
        self, tmp_path, monkeypatch
    ):
        logger = _logger(tmp_path)
        logger.seal_evidence(_evidence(tmp_path, "a.bin"))
        raw = json.loads(logger.chain_file_path.read_text())
        raw[0]["previous_hash"] = "f" * 64
        logger.chain_file_path.write_text(json.dumps(raw))
        monkeypatch.setattr(
            "modules.integrity.hash_chain.HashChainLogger.compute_file_hash",
            staticmethod(MagicMock(side_effect=ChainFileError("no se pudo leer"))),
        )
        result = logger.verify_chain()
        assert result.failures[0]["status"] == BlockStatus.CHAIN_BROKEN.value

    def test_first_failure_index_keeps_earliest(self, tmp_path):
        logger = _logger(tmp_path)
        p1 = _evidence(tmp_path, "a.bin")
        logger.seal_evidence(p1)
        p2 = _evidence(tmp_path, "b.bin")
        logger.seal_evidence(p2)
        p1.unlink()
        p2.unlink()
        result = logger.verify_chain()
        assert result.first_failure_index == 0

    def test_block_can_have_multiple_failure_reasons(self, tmp_path):
        logger = _logger(tmp_path)
        p = _evidence(tmp_path, "a.bin")
        logger.seal_evidence(p)
        raw = json.loads(logger.chain_file_path.read_text())
        raw[0]["previous_hash"] = "f" * 64
        logger.chain_file_path.write_text(json.dumps(raw))
        p.unlink()
        result = logger.verify_chain()
        assert len(result.failures[0]["reasons"]) >= 2
