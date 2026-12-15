"""Las opciones de Metasploit con caracteres de control se rechazan (CVE-2026-5463)."""

from __future__ import annotations

import types

import pytest
from rich.console import Console

from modules.audit.AuditEngine import AuditEngine, _opcion_msf_segura


class _FakeExploit(dict):
    def execute(self, payload: str) -> dict:
        return {"job_id": 1, "payload": payload}


class _FakeModules:
    def __init__(self) -> None:
        self.usados: list[str] = []

    def use(self, tipo: str, nombre: str) -> _FakeExploit:
        self.usados.append(nombre)
        return _FakeExploit()


@pytest.fixture
def engine(monkeypatch: pytest.MonkeyPatch) -> AuditEngine:
    monkeypatch.setattr(AuditEngine, "_verificar_dependencias", lambda self: None)
    eng = AuditEngine(types.SimpleNamespace(console=Console(record=True, width=100)))
    eng.msf_client = types.SimpleNamespace(modules=_FakeModules())  # type: ignore[attr-defined]
    return eng


@pytest.mark.parametrize("valor", ["10.0.0.5", "10.0.0.0/24", 4444, "a b", "ñandú"])
def test_valores_normales_pasan(valor: object) -> None:
    assert _opcion_msf_segura(valor)


@pytest.mark.parametrize(
    "valor", ["10.0.0.5\nset LHOST x", "x\r", "a\x00b", "\x1b[31m", "t\tt"]
)
def test_caracteres_de_control_se_rechazan(valor: str) -> None:
    assert not _opcion_msf_segura(valor)


def test_modulo_con_opcion_inyectada_ni_se_ejecuta(engine: AuditEngine) -> None:
    res = engine.ejecutar_modulo_msf("unix/x", {"RHOSTS": "10.0.0.5\nuse exploit/y"})
    assert res is None
    assert engine.msf_client.modules.usados == []  # type: ignore[attr-defined]
    assert "rechazadas" in engine.console.export_text()  # type: ignore[attr-defined]


def test_clave_inyectada_tambien_se_rechaza(engine: AuditEngine) -> None:
    assert engine.ejecutar_modulo_msf("unix/x", {"RHOSTS\nX": "1"}) is None


def test_opciones_limpias_se_ejecutan(engine: AuditEngine) -> None:
    res = engine.ejecutar_modulo_msf("unix/x", {"RHOSTS": "10.0.0.5", "RPORT": 22})
    assert res == {"job_id": 1, "payload": "generic/shell_reverse_tcp"}
