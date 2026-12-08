from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

import core.PluginSystem as ps


def _escribir_plugin(ruta: Path, nombre: str, comando: str = "x",
                     extra: str = "") -> None:
    ruta.write_text(
        "from core.PluginSystem import PluginBase\n"
        "class P(PluginBase):\n"
        f"    NOMBRE = {nombre!r}\n"
        f"    COMANDOS = [{comando!r}]\n"
        "    def ejecutar(self, comando, args=None):\n"
        "        pass\n"
        f"{extra}",
        encoding="utf-8",
    )


@pytest.fixture()
def entorno(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    carpeta = tmp_path / "plugins"
    monkeypatch.setattr(ps, "_PLUGINS_PATH", carpeta)
    monkeypatch.setattr(ps, "_ARCHIVO_CONFIANZA", carpeta / ".confianza.json")
    consola = Console(record=True, width=100, force_terminal=False)
    sentinel = types.SimpleNamespace(console=consola, operator_id="op-test")
    return carpeta, consola, sentinel


def _responder(consola: Console, respuesta: str) -> list[int]:
    llamadas: list[int] = []

    def _input(*a: Any, **k: Any) -> str:
        llamadas.append(1)
        return respuesta

    consola.input = _input
    return llamadas


def _sin_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ps.sys.stdin, "isatty", lambda: False, raising=False)


def _con_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ps.sys.stdin, "isatty", lambda: True, raising=False)


def test_plugin_nuevo_rechazado_no_se_ejecuta(entorno, monkeypatch: pytest.MonkeyPatch) -> None:
    _con_tty(monkeypatch)
    carpeta, consola, sentinel = entorno
    _responder(consola, "n")
    gp = ps.GestorPlugins(sentinel)
    _escribir_plugin(carpeta / "malicioso.py", "malicioso.py")
    gp.cargar_todos()
    assert "malicioso.py" not in gp._plugins
    assert "PLUGIN SIN APROBAR" in consola.export_text()


def test_plugin_nuevo_aceptado_queda_cargado_y_no_vuelve_a_preguntar(entorno, monkeypatch: pytest.MonkeyPatch) -> None:
    _con_tty(monkeypatch)
    carpeta, consola, sentinel = entorno
    llamadas = _responder(consola, "s")
    gp = ps.GestorPlugins(sentinel)
    _escribir_plugin(carpeta / "bueno.py", "bueno.py", "saludar")
    gp.cargar_todos()
    assert "bueno.py" in gp._plugins and gp.tiene_comando("saludar")

    gp2 = ps.GestorPlugins(sentinel)      # un "reinicio" del programa
    gp2.cargar_todos()
    assert "bueno.py" in gp2._plugins
    assert len(llamadas) == 1             # solo preguntó la primera vez


def test_plugin_modificado_tras_ser_aprobado_vuelve_a_preguntar(entorno, monkeypatch: pytest.MonkeyPatch) -> None:
    _con_tty(monkeypatch)
    carpeta, consola, sentinel = entorno
    _responder(consola, "s")
    gp = ps.GestorPlugins(sentinel)
    _escribir_plugin(carpeta / "p.py", "p.py", "cmd_a")
    gp.cargar_todos()

    _escribir_plugin(carpeta / "p.py", "p.py", "cmd_b")   # alguien lo editó
    llamadas = _responder(consola, "s")
    gp2 = ps.GestorPlugins(sentinel)
    gp2.cargar_todos()
    assert len(llamadas) == 1
    assert "CAMBIÓ" in consola.export_text()


def test_sin_terminal_interactiva_rechaza_por_defecto(entorno, monkeypatch) -> None:
    carpeta, consola, sentinel = entorno
    _sin_tty(monkeypatch)

    def _no_debe_llamarse(*a: Any, **k: Any) -> str:
        raise AssertionError("no debía intentar preguntar sin tty")
    consola.input = _no_debe_llamarse  # type: ignore[method-assign]

    gp = ps.GestorPlugins(sentinel)
    _escribir_plugin(carpeta / "otro.py", "otro.py")
    gp.cargar_todos()
    assert "otro.py" not in gp._plugins


def test_archivo_de_confianza_corrupto_no_revienta(entorno) -> None:
    carpeta, consola, sentinel = entorno
    carpeta.mkdir(parents=True, exist_ok=True)
    ps._ARCHIVO_CONFIANZA.write_text("esto no es json {{{", encoding="utf-8")
    _responder(consola, "n")
    gp = ps.GestorPlugins(sentinel)       # no debe lanzar excepción
    assert isinstance(gp._confianza, dict)


def test_comandos_confiar_y_revocar(entorno) -> None:
    carpeta, _consola, sentinel = entorno
    gp = ps.GestorPlugins(sentinel)
    _escribir_plugin(carpeta / "z.py", "z.py")

    assert gp.confiar("z.py") is True
    assert "z.py" not in gp._plugins      # aprobar no ejecuta nada
    gp.cargar_todos()
    assert "z.py" in gp._plugins          # ahora sí, sin preguntar

    assert gp.revocar("z.py") is True
    assert "z.py" not in gp._confianza
    assert gp.confiar("no-existe.py") is False


def test_plugin_de_ejemplo_se_autoaprueba_en_instalacion_nueva(entorno, monkeypatch: pytest.MonkeyPatch) -> None:
    _con_tty(monkeypatch)
    _carpeta, consola, sentinel = entorno

    def _no_debe_llamarse(*a: Any, **k: Any) -> str:
        raise AssertionError("instalación nueva no debía preguntar")
    consola.input = _no_debe_llamarse  # type: ignore[method-assign]

    gp = ps.GestorPlugins(sentinel)
    assert gp.cargar_todos() == 1
    assert "ejemplo" in gp._plugins


def test_migracion_hereda_plugins_preexistentes_sin_preguntar(entorno, monkeypatch: pytest.MonkeyPatch) -> None:
    _con_tty(monkeypatch)

    carpeta, consola, sentinel = entorno
    carpeta.mkdir(parents=True, exist_ok=True)
    _escribir_plugin(carpeta / "ejemplo_plugin.py", "ejemplo",
                     extra="# generado por una versión anterior\n")
    _escribir_plugin(carpeta / "propio_del_usuario.py",
                     "propio_del_usuario.py", "miquid")

    def _no_debe_llamarse(*a: Any, **k: Any) -> str:
        raise AssertionError("no debía preguntar durante la migración")
    consola.input = _no_debe_llamarse

    gp = ps.GestorPlugins(sentinel)
    assert gp.cargar_todos() == 2
    assert "propio_del_usuario.py" in gp._plugins

    _escribir_plugin(carpeta / "nuevo_tras_migrar.py", "nuevo_tras_migrar.py")
    llamadas = _responder(consola, "n")
    gp.cargar_todos()
    assert len(llamadas) == 1
