from __future__ import annotations

import runpy
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import core.Recovery as recovery_mod
from core.Recovery import SentinelRecovery, _expandir_rutas


def _fake_security(sentinel=None, restaurar_resultado=True):
    sec = MagicMock()
    sec.sentinel = sentinel
    if isinstance(restaurar_resultado, dict):
        sec.desencriptar_archivo.side_effect = lambda ruta: restaurar_resultado[str(ruta)]
    else:
        sec.desencriptar_archivo.return_value = restaurar_resultado
    return sec


class TestExpandirRutas:
    def test_missing_path_is_excluded(self, tmp_path):
        assert _expandir_rutas([tmp_path / "no_existe.bin"]) == []

    def test_existing_file_is_included(self, tmp_path):
        p = tmp_path / "a.bin"
        p.write_bytes(b"x")
        assert _expandir_rutas([p]) == [p]

    def test_directory_expands_to_its_files(self, tmp_path):
        d = tmp_path / "dir"
        d.mkdir()
        f1 = d / "a.txt"
        f2 = d / "b.txt"
        f1.write_text("1")
        f2.write_text("2")
        result = _expandir_rutas([d])
        assert set(result) == {f1, f2}

    def test_directory_expands_recursively(self, tmp_path):
        d = tmp_path / "dir"
        nested = d / "sub"
        nested.mkdir(parents=True)
        f = nested / "c.txt"
        f.write_text("3")
        assert _expandir_rutas([d]) == [f]

    def test_empty_directory_contributes_nothing(self, tmp_path):
        d = tmp_path / "vacio"
        d.mkdir()
        assert _expandir_rutas([d]) == []

    def test_mixed_inputs_combine_correctly(self, tmp_path):
        d = tmp_path / "dir"
        d.mkdir()
        f_in_dir = d / "x.txt"
        f_in_dir.write_text("x")
        standalone = tmp_path / "solo.bin"
        standalone.write_bytes(b"y")
        missing = tmp_path / "no_existe.bin"
        result = _expandir_rutas([d, standalone, missing])
        assert set(result) == {f_in_dir, standalone}


class TestSentinelRecoveryInit:
    def test_raises_valueerror_when_security_module_is_none(self):
        with pytest.raises(ValueError):
            SentinelRecovery(None)

    def test_uses_sentinel_console_when_available(self):
        fake_console = MagicMock()
        sentinel = MagicMock(console=fake_console)
        sec = _fake_security(sentinel=sentinel)
        recovery = SentinelRecovery(sec)
        assert recovery._console is fake_console

    def test_creates_new_console_when_sentinel_attr_absent(self):
        sec = MagicMock(spec=[])
        recovery = SentinelRecovery(sec)
        assert recovery._console is not None

    def test_creates_new_console_when_sentinel_is_none(self):
        sec = _fake_security(sentinel=None)
        recovery = SentinelRecovery(sec)
        assert recovery._console is not None

    def test_creates_new_console_when_sentinel_lacks_console_attr(self):
        sentinel = MagicMock(spec=[])
        sec = _fake_security(sentinel=sentinel)
        recovery = SentinelRecovery(sec)
        assert recovery._console is not None


class TestEjecutarRescate:
    def test_uses_default_files_when_archivos_is_none(self, monkeypatch):
        sec = _fake_security()
        recovery = SentinelRecovery(sec)
        spy = MagicMock(return_value=[])
        monkeypatch.setattr(recovery_mod, "_expandir_rutas", spy)
        recovery.ejecutar_rescate(None)
        spy.assert_called_once_with(recovery_mod._ARCHIVOS_DEFAULT)

    def test_empty_list_is_not_replaced_by_default(self, monkeypatch):
        sec = _fake_security()
        recovery = SentinelRecovery(sec)
        spy = MagicMock(return_value=[])
        monkeypatch.setattr(recovery_mod, "_expandir_rutas", spy)
        recovery.ejecutar_rescate([])
        spy.assert_called_once_with([])

    def test_no_files_found_prints_warning_and_returns_zero(self, tmp_path):
        sec = _fake_security()
        recovery = SentinelRecovery(sec)
        result = recovery.ejecutar_rescate([tmp_path / "no_existe.bin"])
        assert result == 0
        sec.desencriptar_archivo.assert_not_called()

    def test_all_files_restored_returns_full_count_and_logs_info(self, tmp_path, monkeypatch):
        f1 = tmp_path / "a.bin"
        f2 = tmp_path / "b.bin"
        f1.write_bytes(b"1")
        f2.write_bytes(b"2")
        sec = _fake_security(restaurar_resultado=True)
        recovery = SentinelRecovery(sec)
        log_spy = MagicMock()
        monkeypatch.setattr(recovery_mod.log, "info", log_spy)
        result = recovery.ejecutar_rescate([f1, f2])
        assert result == 2
        log_spy.assert_called_once()

    def test_partial_restoration_counts_only_successes(self, tmp_path, monkeypatch):
        f1 = tmp_path / "a.bin"
        f2 = tmp_path / "b.bin"
        f1.write_bytes(b"1")
        f2.write_bytes(b"2")
        sec = _fake_security(restaurar_resultado={str(f1): True, str(f2): False})
        recovery = SentinelRecovery(sec)
        log_spy = MagicMock()
        monkeypatch.setattr(recovery_mod.log, "info", log_spy)
        result = recovery.ejecutar_rescate([f1, f2])
        assert result == 1
        log_spy.assert_called_once()

    def test_no_file_restored_logs_warning(self, tmp_path, monkeypatch):
        f1 = tmp_path / "a.bin"
        f1.write_bytes(b"1")
        sec = _fake_security(restaurar_resultado=False)
        recovery = SentinelRecovery(sec)
        warn_spy = MagicMock()
        monkeypatch.setattr(recovery_mod.log, "warning", warn_spy)
        result = recovery.ejecutar_rescate([f1])
        assert result == 0
        warn_spy.assert_called_once()

    def test_calls_desencriptar_archivo_once_per_file_in_order(self, tmp_path):
        f1 = tmp_path / "a.bin"
        f2 = tmp_path / "b.bin"
        f1.write_bytes(b"1")
        f2.write_bytes(b"2")
        sec = _fake_security(restaurar_resultado=True)
        recovery = SentinelRecovery(sec)
        recovery.ejecutar_rescate([f1, f2])
        assert sec.desencriptar_archivo.call_args_list == [((f1,),), ((f2,),)]

    def test_table_rows_mark_success_and_failure_distinctly(self, tmp_path, monkeypatch):
        f1 = tmp_path / "a.bin"
        f2 = tmp_path / "b.bin"
        f1.write_bytes(b"1")
        f2.write_bytes(b"2")
        sec = _fake_security(restaurar_resultado={str(f1): True, str(f2): False})
        recovery = SentinelRecovery(sec)
        table_cls = MagicMock()
        monkeypatch.setattr(recovery_mod, "Table", table_cls)
        recovery.ejecutar_rescate([f1, f2])
        tabla = table_cls.return_value
        rows = tabla.add_row.call_args_list
        assert "Restaurado" in rows[0].args[1]
        assert "Error" in rows[1].args[1]

    def test_prints_initial_panel(self, tmp_path):
        sentinel = MagicMock(console=MagicMock())
        sec = _fake_security(sentinel=sentinel)
        recovery = SentinelRecovery(sec)
        recovery.ejecutar_rescate([])
        assert recovery._console.print.call_count >= 1


class TestListarArchivosCifrables:
    def test_delegates_to_expandir_rutas_with_default_files(self, tmp_path, monkeypatch):
        f = tmp_path / "a.bin"
        f.write_bytes(b"1")
        monkeypatch.setattr(recovery_mod, "_ARCHIVOS_DEFAULT", [f])
        sec = _fake_security()
        recovery = SentinelRecovery(sec)
        assert recovery.listar_archivos_cifrables() == [f]


class TestMainBlock:
    def test_runs_with_no_cli_args(self, monkeypatch):
        fake_security_cls = MagicMock()
        monkeypatch.setattr("core.Security.SecurityModule", fake_security_cls)
        monkeypatch.setattr(sys, "argv", ["Recovery.py"])
        runpy.run_path(str(Path(recovery_mod.__file__)), run_name="__main__")
        fake_security_cls.assert_called_once()

    def test_runs_with_cli_file_arguments(self, monkeypatch, tmp_path):
        fake_security_cls = MagicMock()
        monkeypatch.setattr("core.Security.SecurityModule", fake_security_cls)
        f = tmp_path / "a.bin"
        f.write_bytes(b"1")
        monkeypatch.setattr(sys, "argv", ["Recovery.py", str(f)])
        runpy.run_path(str(Path(recovery_mod.__file__)), run_name="__main__")
        fake_security_cls.return_value.desencriptar_archivo.assert_called_once_with(f)
