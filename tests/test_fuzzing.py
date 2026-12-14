from __future__ import annotations

import json
import string
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from core.evidence_bridge import register_evidence
from sentinel import SentinelPackagingError
from sentinel.integrity.keys import KeyManager, OperatorIdentity
from sentinel.packaging import sae
from sentinel.packaging.sae import (
    SAEError,
    SAEPackError,
    SAEUnpackError,
    SAEVerifyError,
)


FUZZ_SETTINGS = settings(
    max_examples=500,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow,
                           HealthCheck.function_scoped_fixture],
)


FUZZ_SETTINGS_IO = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow,
                           HealthCheck.function_scoped_fixture],
)


PATH_TRAVERSAL_PAYLOADS = [
    "../../../etc/passwd",
    "..\\..\\..\\Windows\\System32\\config\\SAM",
    "../../../../../../etc/shadow",
    "....//....//etc/passwd",
    "artifacts/../../../etc/passwd",
    "/etc/passwd",
    "\\\\server\\share\\x",
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
]

NULL_AND_CONTROL_PAYLOADS = [
    "\x00",
    "a\x00b",
    "manifest.json\x00.txt",
    "\r\n\r\n",
    "\x1b[31mFAKE\x1b[0m",
]


@st.composite
def malicious_strings(draw: st.DrawFn) -> str:

    return draw(
        st.one_of(
            st.sampled_from(PATH_TRAVERSAL_PAYLOADS),
            st.sampled_from(NULL_AND_CONTROL_PAYLOADS),
            st.text(min_size=0, max_size=200),
            st.text(alphabet=st.characters(min_codepoint=0,
                    max_codepoint=0x10FFFF), max_size=100),
            st.text(min_size=5_000, max_size=20_000),  # string gigante
        )
    )


def json_scalar() -> st.SearchStrategy[Any]:
    return st.one_of(
        st.none(),
        st.booleans(),
        st.integers(min_value=-(2**63), max_value=2**63),
        st.floats(allow_nan=True, allow_infinity=True),
        malicious_strings(),
    )


def json_value() -> st.SearchStrategy[Any]:

    return st.recursive(
        json_scalar(),
        lambda children: st.one_of(
            st.lists(children, max_size=8),
            st.dictionaries(st.text(max_size=20), children, max_size=8),
        ),
        max_leaves=30,
    )


def malformed_manifest_dict() -> st.SearchStrategy[dict[str, Any]]:

    llaves_posibles = {
        "schema_version": st.one_of(st.just("1.0"), json_scalar(), json_value()),
        "artifact_id": st.one_of(malicious_strings(), json_scalar(), json_value()),
        "type": st.one_of(malicious_strings(), json_scalar()),
        "operator_id": st.one_of(malicious_strings(), json_scalar()),
        "file": st.one_of(
            st.fixed_dictionaries(
                {
                    "name": malicious_strings(),
                    "size_bytes": st.one_of(st.integers(), json_scalar()),
                    "sha256": malicious_strings(),
                }
            ),
            json_scalar(),
            json_value(),
        ),
        "auxiliary_files": st.one_of(
            st.lists(malicious_strings(),
                     max_size=5), json_scalar(), json_value()
        ),
        "signature": st.one_of(json_value(), json_scalar()),
        "details": json_value(),
    }

    return st.dictionaries(
        keys=st.sampled_from(sorted(llaves_posibles)),
        values=st.one_of(*llaves_posibles.values()),
        max_size=len(llaves_posibles),
    )


def malicious_zip_member_name() -> st.SearchStrategy[str]:
    return st.one_of(
        st.sampled_from(PATH_TRAVERSAL_PAYLOADS),
        st.sampled_from(NULL_AND_CONTROL_PAYLOADS),
        st.text(alphabet=string.ascii_letters +
                "/.\\:_-", min_size=1, max_size=60),
    )


def _fake_key_manager(operator_id: str = "op-fuzz") -> KeyManager:
    private_key = Ed25519PrivateKey.generate()
    pub_raw = private_key.public_key().public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=[
                            "Encoding"]).Encoding.Raw,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=[
                          "PublicFormat"]).PublicFormat.Raw,
    )
    import base64
    import hashlib

    identity = OperatorIdentity(
        operator_id=operator_id,
        display_name="Operador de Fuzzing",
        pubkey_b64=base64.b64encode(pub_raw).decode("ascii"),
        pubkey_fingerprint=hashlib.sha256(pub_raw).hexdigest()[:16],
        created_at="2026-01-01T00:00:00Z",
    )
    return KeyManager(identity=identity, service="sentinel-anubis-fuzz", _private_key=private_key)


@pytest.fixture
def operador_fuzz(monkeypatch: pytest.MonkeyPatch) -> KeyManager:
    """Parchea evidence_bridge.KeyManager.load para no depender del
    keyring real del sistema operativo durante el fuzzing."""
    km = _fake_key_manager()
    import core.evidence_bridge as eb

    monkeypatch.setattr(eb.KeyManager, "load",
                        classmethod(lambda cls, *a, **kw: km))
    return km


@FUZZ_SETTINGS_IO
@given(
    artifact_type=malicious_strings(),
    details=json_value(),
)
def test_register_evidence_nunca_lanza_excepcion_no_controlada(
    operador_fuzz: KeyManager, artifact_type: str, details: Any
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp) / "ws"
        workspace.mkdir()
        artefacto = Path(tmp) / "evidencia.bin"
        artefacto.write_bytes(b"contenido de prueba")

        details_dict = details if isinstance(details, dict) else {
            "valor": details}

        try:
            resultado = register_evidence(
                workspace=workspace,
                operator_id="op-fuzz",
                artifact_path=artefacto,
                artifact_type=artifact_type,
                details=details_dict,
            )
        except RuntimeError:

            return
        except FileNotFoundError:

            return

        assert isinstance(resultado, Path)
        assert resultado.is_dir()


@FUZZ_SETTINGS_IO
@given(details=json_value())
def test_register_evidence_artifact_type_vacio_o_raro(
    operador_fuzz: KeyManager, details: Any
) -> None:

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp) / "ws"
        workspace.mkdir()
        artefacto = Path(tmp) / "evidencia.bin"
        artefacto.write_bytes(b"x")

        try:
            register_evidence(
                workspace=workspace,
                operator_id="op-fuzz",
                artifact_path=artefacto,
                artifact_type="",
                details=details if isinstance(details, dict) else None,
            )
        except (RuntimeError, FileNotFoundError):
            pass

        permitido = (workspace / "data" / "evidence").resolve()
        custody_log = (workspace / "custody.log").resolve()
        for ruta in workspace.rglob("*"):
            if ruta.is_file():
                assert (
                    str(ruta.resolve()).startswith(str(permitido))
                    or ruta == artefacto
                    or ruta.resolve() == custody_log
                )


@FUZZ_SETTINGS
@given(contenido=st.one_of(st.binary(max_size=5000), st.text(max_size=5000)))
def test_read_artifact_manifest_bytes_arbitrarios(contenido: bytes | str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        datos = contenido.encode(
            "utf-8", errors="surrogatepass") if isinstance(contenido, str) else contenido
        (d / "manifest.json").write_bytes(datos)
        try:
            sae._read_artifact_manifest(d)
        except SAEPackError:
            pass
        except UnicodeDecodeError:
            pytest.fail(
                "UnicodeDecodeError escapó sin envolverse en SAEPackError "
                "— manifest.json con bytes inválidos debe rechazarse, no "
                "tumbar el proceso."
            )


@FUZZ_SETTINGS
@given(manifest=malformed_manifest_dict())
def test_read_artifact_manifest_json_valido_pero_mal_formado(
    manifest: dict[str, Any],
) -> None:

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        try:
            texto = json.dumps(manifest, allow_nan=True)
        except (ValueError, TypeError):

            return
        (d / "manifest.json").write_text(texto, encoding="utf-8")

        try:
            resultado = sae._read_artifact_manifest(d)

            assert isinstance(resultado, dict)
        except SAEPackError:
            pass
        except (KeyError, TypeError, AttributeError) as e:
            pytest.fail(
                f"Excepción no controlada ({type(e).__name__}: {e}) leyendo "
                f"un manifiesto JSON válido pero mal formado: {manifest!r}"
            )


@FUZZ_SETTINGS_IO
@given(nombre_malicioso=malicious_zip_member_name())
def test_unpack_rechaza_zip_slip(nombre_malicioso: str) -> None:

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        zip_path = base / "paquete.sae"
        destino = base / "salida"

        with zipfile.ZipFile(zip_path, "w") as zf:
            try:
                zf.writestr(nombre_malicioso, b"contenido-atacante")
            except (ValueError, UnicodeEncodeError):

                return

        try:
            sae.unpack(zip_path, destino, max_total_bytes=10_000, max_ratio=50)
        except SAEUnpackError:
            pass
        except SAEError:
            pass

        for ruta in base.rglob("*"):
            if ruta.is_file() and ruta != zip_path:
                assert str(ruta.resolve()).startswith(str(destino.resolve())), (
                    f"¡Zip Slip real! Se escribió fuera del destino: {ruta}"
                )


def test_unpack_rechaza_bomba_de_compresion_por_ratio() -> None:

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        zip_path = base / "bomba.sae"
        destino = base / "salida"

        carga_util = b"\x00" * (20 * 1024 * 1024)
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("artifacts/art-x/data.bin", carga_util)

        with pytest.raises(SAEUnpackError, match="compression ratio|zip bomb"):
            sae.unpack(zip_path, destino,
                       max_total_bytes=10**12, max_ratio=100)


def test_unpack_rechaza_bomba_de_compresion_por_tamano_total() -> None:

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        zip_path = base / "bomba_total.sae"
        destino = base / "salida"

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as zf:
            for i in range(5):

                zf.writestr(
                    f"artifacts/art-{i}/data.bin", bytes(range(256)) * 20)

        with pytest.raises(SAEUnpackError, match="exceeds|total|zip bomb"):
            sae.unpack(zip_path, destino,
                       max_total_bytes=1000, max_ratio=10**9)


@FUZZ_SETTINGS_IO
@given(basura=st.binary(min_size=0, max_size=2000))
def test_unpack_rechaza_zip_corrupto(basura: bytes) -> None:

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        falso_zip = base / "corrupto.sae"
        falso_zip.write_bytes(basura)
        destino = base / "salida"

        try:
            sae.unpack(falso_zip, destino)
        except SAEUnpackError:
            pass
        except zipfile.BadZipFile:
            pytest.fail(
                "zipfile.BadZipFile escapó de unpack() sin envolverse en "
                "SAEUnpackError."
            )


def _construir_sae_con_manifiesto(
    zip_path: Path, manifest_bytes: bytes, incluir_miembros_requeridos: bool = True
) -> None:
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(sae.MANIFEST_MEMBER, manifest_bytes)
        if incluir_miembros_requeridos:
            zf.writestr(sae.MANIFEST_SIG_MEMBER, b"{}")
            zf.writestr(sae.CUSTODY_MEMBER, b"")


@FUZZ_SETTINGS
@given(manifest_dict=malformed_manifest_dict())
def test_verify_manifest_json_valido_pero_arbitrario(manifest_dict: dict[str, Any]) -> None:

    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / "paquete.sae"
        try:
            manifest_bytes = json.dumps(manifest_dict).encode("utf-8")
        except (ValueError, TypeError):
            return
        _construir_sae_con_manifiesto(zip_path, manifest_bytes)

        try:
            reporte = sae.verify(zip_path, operators=None,
                                 verify_custody_chain=False)
        except SAEVerifyError:
            return
        except SentinelPackagingError:
            return

        assert isinstance(reporte, sae.SAEVerificationReport)
        assert isinstance(reporte.valid, bool)
        assert isinstance(reporte.issues, tuple)


@FUZZ_SETTINGS
@given(basura=st.one_of(st.binary(max_size=2000), st.text(max_size=2000)))
def test_verify_manifest_no_es_json(basura: bytes | str) -> None:

    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / "paquete.sae"
        datos = basura.encode(
            "utf-8", errors="surrogatepass") if isinstance(basura, str) else basura
        _construir_sae_con_manifiesto(zip_path, datos)

        try:
            reporte = sae.verify(zip_path, operators=None,
                                 verify_custody_chain=False)
            assert reporte.valid is False
        except SAEVerifyError:
            pass
        except json.JSONDecodeError:
            pytest.fail("JSONDecodeError escapó de verify() sin envolverse.")


@FUZZ_SETTINGS
@given(entradas=st.lists(json_value(), max_size=6))
def test_verify_lista_de_artefactos_arbitraria(entradas: list[Any]) -> None:

    manifest_dict = {
        "schema_version": sae.PACKAGE_SCHEMA_VERSION,
        "package_id": "pkg-fuzz",
        "artifacts": entradas,
        "custody_log_sha256": None,
        "custody_entries_count": None,
    }
    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / "paquete.sae"
        _construir_sae_con_manifiesto(
            zip_path, json.dumps(manifest_dict).encode("utf-8")
        )
        try:
            reporte = sae.verify(zip_path, operators=None,
                                 verify_custody_chain=False)
        except SAEVerifyError:
            return
        assert isinstance(reporte, sae.SAEVerificationReport)


if __name__ == "__main__":
    import sys

    if "--atheris" in sys.argv:
        try:
            import atheris
        except ImportError as e:
            raise SystemExit(
                "atheris no está instalado (pip install atheris); "
                "no disponible/soportado en todas las plataformas de este "
                "proyecto (ver comentario arriba)."
            ) from e

        sys.argv.remove("--atheris")

        def _target_unpack(data: bytes) -> None:
            fdp = atheris.FuzzedDataProvider(data)
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                zip_path = base / "fuzz.sae"
                zip_path.write_bytes(fdp.ConsumeBytes(len(data)))
                try:
                    sae.unpack(zip_path, base / "salida")
                except SAEError:
                    pass
                except zipfile.BadZipFile:
                    raise AssertionError(
                        "BadZipFile sin envolver en SAEUnpackError"
                    ) from None

        atheris.Setup(sys.argv, _target_unpack)
        atheris.Fuzz()
