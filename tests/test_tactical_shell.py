from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest
from prompt_toolkit.document import Document

from core.tactical_shell import (
    SUBCOMANDOS,
    ComandoLexer,
    TacticalShell,
    _CompletadorDinamico,
)


def _sentinel(**extra: Any) -> types.SimpleNamespace:
    base = dict(
        _command_map={"status": None, "soc": None, "proyecto": None},
        plugins=None,
        gp=None,
        soc=None,
        power=None,
    )
    base.update(extra)
    return types.SimpleNamespace(**base)


@pytest.fixture()
def shell(tmp_path: Path) -> TacticalShell:
    return TacticalShell(_sentinel(), ruta_historial=tmp_path / "historial")


def _pintar(comandos: frozenset[str], linea: str) -> list[tuple[str, str]]:
    lexer = ComandoLexer(lambda: comandos)
    doc = Document(linea)
    return lexer.lex_document(doc)(0)


def test_lexer_linea_vacia() -> None:
    assert _pintar(frozenset({"status"}), "") == [("", "")]


def test_lexer_comando_valido_se_pinta_de_verde() -> None:
    tokens = _pintar(frozenset({"status"}), "status")
    assert tokens == [("class:cmd.valido", "status")]


def test_lexer_comando_invalido_se_pinta_de_rojo() -> None:
    tokens = _pintar(frozenset({"status"}), "noexiste")
    assert tokens == [("class:cmd.invalido", "noexiste")]


def test_lexer_distingue_mayusculas_minusculas() -> None:
    tokens = _pintar(frozenset({"status"}), "STATUS")
    assert tokens[0][0] == "class:cmd.valido"


def test_lexer_solo_colorea_el_primer_token() -> None:
    tokens = _pintar(frozenset({"soc"}), "soc start --live")
    assert tokens == [("class:cmd.valido", "soc"), ("", " start --live")]


def test_lexer_reevalua_en_cada_llamada() -> None:
    comandos = {"status"}
    lexer = ComandoLexer(lambda: frozenset(comandos))
    get_line = lexer.lex_document(Document("nuevo"))
    assert get_line(0)[0][0] == "class:cmd.invalido"
    comandos.add("nuevo")
    assert lexer.lex_document(Document("nuevo"))(0)[0][0] == "class:cmd.valido"


def test_completador_arma_subcomandos_anidados_conocidos() -> None:
    comp = _CompletadorDinamico(lambda: frozenset({"proyecto"}))
    comp._refrescar_si_hace_falta()
    doc = Document("proyecto ", cursor_position=len("proyecto "))
    sugeridas = {c.text for c in comp._delegado.get_completions(doc, None)}
    assert sugeridas == set(SUBCOMANDOS["proyecto"])


def test_completador_sin_subcomandos_no_sugiere_nada_tras_el_espacio() -> None:
    comp = _CompletadorDinamico(lambda: frozenset({"status"}))
    comp._refrescar_si_hace_falta()
    doc = Document("status ", cursor_position=len("status "))
    assert list(comp._delegado.get_completions(doc, None)) == []


def test_completador_no_reconstruye_si_el_set_no_cambio() -> None:
    llamadas = {"n": 0}
    fijo = frozenset({"status"})

    class ContadorCompleter:
        @staticmethod
        def from_nested_dict(_: dict) -> str:
            llamadas["n"] += 1
            return f"delegado-{llamadas['n']}"

    comp = _CompletadorDinamico(lambda: fijo)
    import core.tactical_shell as ts

    original = ts.NestedCompleter
    ts.NestedCompleter = ContadorCompleter
    try:
        comp._refrescar_si_hace_falta()
        comp._refrescar_si_hace_falta()
        comp._refrescar_si_hace_falta()
    finally:
        ts.NestedCompleter = original
    assert llamadas["n"] == 1


def test_completador_si_reconstruye_cuando_el_set_cambia() -> None:
    estado = {"cmds": frozenset({"status"})}
    comp = _CompletadorDinamico(lambda: estado["cmds"])
    comp._refrescar_si_hace_falta()
    primero = comp._delegado
    estado["cmds"] = frozenset({"status", "soc"})
    comp._refrescar_si_hace_falta()
    assert comp._delegado is not primero


def test_comandos_validos_incluye_los_del_sentinel_y_los_fijos(tmp_path: Path) -> None:
    sh = TacticalShell(
        _sentinel(_command_map={"status": None}), ruta_historial=tmp_path / "h"
    )
    assert sh._comandos_validos() == frozenset({"status", "exit", "help", "?"})


def test_comandos_validos_sin_plugins_no_revienta(tmp_path: Path) -> None:
    sh = TacticalShell(_sentinel(plugins=None), ruta_historial=tmp_path / "h")
    sh._comandos_validos()  # no debe lanzar


def test_comandos_validos_suma_los_de_plugins(tmp_path: Path) -> None:
    plugins = types.SimpleNamespace(comandos_registrados=lambda: {"miquid"})
    sh = TacticalShell(_sentinel(plugins=plugins), ruta_historial=tmp_path / "h")
    assert "miquid" in sh._comandos_validos()


def test_comandos_validos_tolera_que_plugins_falle(tmp_path: Path) -> None:
    def explota() -> set[str]:
        raise RuntimeError("roto")

    plugins = types.SimpleNamespace(comandos_registrados=explota)
    sh = TacticalShell(_sentinel(plugins=plugins), ruta_historial=tmp_path / "h")
    sh._comandos_validos()  # no debe lanzar pese a que el plugin esté roto


def _texto_barra(sh: TacticalShell) -> str:
    return "".join(t for _, t in sh._bottom_toolbar())


def test_barra_sin_proyecto(shell: TacticalShell) -> None:
    assert "sin proyecto" in _texto_barra(shell)


def test_barra_con_proyecto_activo(tmp_path: Path) -> None:
    gp = types.SimpleNamespace(proyecto_activo=types.SimpleNamespace(nombre="OP-Alpha"))
    sh = TacticalShell(_sentinel(gp=gp), ruta_historial=tmp_path / "h")
    assert "OP-Alpha" in _texto_barra(sh)


@pytest.mark.parametrize(
    ("modo", "esperado"),
    [
        ("AUTÓNOMO (bloqueo nftables en el kernel, con caducidad)", "SOC: LIVE"),
        ("DRY-RUN (simulando bloqueo)", "SOC: SIMULATE"),
    ],
)
def test_barra_soc_activo(tmp_path: Path, modo: str, esperado: str) -> None:
    soc = types.SimpleNamespace(activo=True, _modo=modo)
    sh = TacticalShell(_sentinel(soc=soc), ruta_historial=tmp_path / "h")
    assert esperado in _texto_barra(sh)


def test_barra_soc_inactivo(tmp_path: Path) -> None:
    soc = types.SimpleNamespace(activo=False, _modo="")
    sh = TacticalShell(_sentinel(soc=soc), ruta_historial=tmp_path / "h")
    assert "SOC: OFF" in _texto_barra(sh)


def test_barra_sin_power(shell: TacticalShell) -> None:
    assert "BAT: N/D" in _texto_barra(shell)


def test_barra_bateria_normal(tmp_path: Path) -> None:
    power = types.SimpleNamespace(
        get_battery_level=lambda: 80, is_charging=lambda: False
    )
    sh = TacticalShell(_sentinel(power=power), ruta_historial=tmp_path / "h")
    assert "BAT: 80%" in _texto_barra(sh)


def test_barra_bateria_cargando_muestra_rayo(tmp_path: Path) -> None:
    power = types.SimpleNamespace(
        get_battery_level=lambda: 50, is_charging=lambda: True
    )
    sh = TacticalShell(_sentinel(power=power), ruta_historial=tmp_path / "h")
    assert "⚡" in _texto_barra(sh)


def test_barra_bateria_baja_sin_cargar_usa_estilo_de_alerta(tmp_path: Path) -> None:
    power = types.SimpleNamespace(
        get_battery_level=lambda: 10, is_charging=lambda: False
    )
    sh = TacticalShell(_sentinel(power=power), ruta_historial=tmp_path / "h")
    estilos = {s for s, _ in sh._bottom_toolbar()}
    assert "class:bottom-toolbar.bateria-baja" in estilos


def test_barra_power_que_falla_no_revienta(tmp_path: Path) -> None:
    def explota() -> int:
        raise RuntimeError("sin acceso al hardware")

    power = types.SimpleNamespace(get_battery_level=explota, is_charging=lambda: False)
    sh = TacticalShell(_sentinel(power=power), ruta_historial=tmp_path / "h")
    assert "BAT: N/D" in _texto_barra(sh)


def test_prompt_sin_proyecto_no_tiene_corchetes(shell: TacticalShell) -> None:
    texto = "".join(t for _, t in shell._mensaje_prompt())
    assert "[" not in texto
    assert "AnubisOS" in texto and "Sentinel" in texto


def test_prompt_con_proyecto_muestra_su_nombre(tmp_path: Path) -> None:
    gp = types.SimpleNamespace(proyecto_activo=types.SimpleNamespace(nombre="OP-Beta"))
    sh = TacticalShell(_sentinel(gp=gp), ruta_historial=tmp_path / "h")
    assert "[OP-Beta]" in "".join(t for _, t in sh._mensaje_prompt())


def test_shell_usa_la_ruta_de_historial_indicada(tmp_path: Path) -> None:
    ruta = tmp_path / "subcarpeta" / "mi_historial"
    TacticalShell(_sentinel(), ruta_historial=ruta)
