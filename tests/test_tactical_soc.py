"""Pruebas del SOC táctico: ingesta de eve.json, motor de alertas y estado."""
from __future__ import annotations

import asyncio
import json
import logging
import types
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

import core.tactical_soc as ts
from core.async_runtime import AsyncRuntime
from core.kernel_firewall import descubrir_ips_criticas, normalizar_ip
from core.soc_manager import SOCManager


def alerta(ip: Any, sev: Any = 1, firma: str = "ET TEST") -> dict[str, Any]:
    return {"event_type": "alert", "src_ip": ip,
            "alert": {"severity": sev, "signature": firma}}


def linea(ev: dict[str, Any]) -> str:
    return json.dumps(ev) + "\n"


class PlaybookEspia:
    def __init__(self) -> None:
        self.ips: list[str] = []

    async def responder(self, evento: dict[str, Any], ip: str, dry_run: bool) -> None:
        self.ips.append(ip)


def correr_soc(eventos: list[Any], regla: ts.ReglaRespuesta | None = None,
               on_alerta=None) -> tuple[PlaybookEspia, ts.TacticalSOC, asyncio.Task | None]:
    spy = PlaybookEspia()
    regla = regla or ts.ReglaRespuesta(dry_run=False, cooldown_seg=0)

    async def _go() -> tuple[ts.TacticalSOC, BaseException | None]:
        soc = ts.TacticalSOC(ts.FeedSimulado(eventos, intervalo=0.001), spy, regla,
                             on_alerta=on_alerta)
        tarea = asyncio.create_task(soc.ejecutar())
        await asyncio.sleep(0.15)
        err = tarea.exception() if tarea.done() and not tarea.cancelled() else None
        tarea.cancel()
        return soc, err

    soc, err = asyncio.run(_go())
    assert err is None, f"el SOC se cayó: {err!r}"
    return spy, soc, None


# ── IngestaSuricata ────────────────────────────────────────────────────
def leer(ing: ts.IngestaSuricata, acciones) -> list[str]:
    """Ejecuta la ingesta mientras `acciones(esperar)` modifica el archivo."""
    vistos: list[str] = []

    async def _go() -> None:
        async def consumir() -> None:
            async for e in ing.eventos():
                vistos.append(e["src_ip"])
        t = asyncio.create_task(consumir())
        await acciones(lambda s=0.15: asyncio.sleep(s))
        t.cancel()

    asyncio.run(_go())
    return vistos


def test_ingesta_ignora_el_historial_al_arrancar(tmp_path: Path) -> None:
    f = tmp_path / "eve.json"
    f.write_text("".join(linea(alerta(f"203.0.113.{i}")) for i in range(1, 4)))

    async def acciones(esperar) -> None:
        await esperar()
        with f.open("a") as fh:
            fh.write(linea(alerta("198.51.100.1")))
        await esperar()

    assert leer(ts.IngestaSuricata(f, poll_interval=0.02), acciones) == ["198.51.100.1"]


def test_ingesta_desde_inicio_relee_todo(tmp_path: Path) -> None:
    f = tmp_path / "eve.json"
    f.write_text(linea(alerta("203.0.113.1")))

    async def acciones(esperar) -> None:
        await esperar()

    assert leer(ts.IngestaSuricata(f, 0.02, desde_inicio=True), acciones) == ["203.0.113.1"]


def test_ingesta_no_pierde_lineas_escritas_a_medias(tmp_path: Path) -> None:
    f = tmp_path / "eve.json"
    f.write_text("")
    completa = linea(alerta("198.51.100.9"))

    async def acciones(esperar) -> None:
        await esperar()
        with f.open("a") as fh:
            fh.write(completa[:20])
        await esperar()
        with f.open("a") as fh:
            fh.write(completa[20:])
        await esperar()

    assert leer(ts.IngestaSuricata(f, poll_interval=0.02), acciones) == ["198.51.100.9"]


def test_ingesta_detecta_rotacion(tmp_path: Path) -> None:
    f = tmp_path / "eve.json"
    f.write_text(linea(alerta("203.0.113.1")) * 5)

    async def acciones(esperar) -> None:
        await esperar()
        f.rename(tmp_path / "eve.json.1")
        f.write_text(linea(alerta("198.51.100.2")))      # archivo nuevo, más corto
        await esperar()

    assert leer(ts.IngestaSuricata(f, poll_interval=0.02), acciones) == ["198.51.100.2"]


def test_ingesta_archivo_que_aparece_despues_se_lee_completo(tmp_path: Path) -> None:
    f = tmp_path / "eve.json"                            # todavía no existe

    async def acciones(esperar) -> None:
        await esperar()
        f.write_text(linea(alerta("198.51.100.3")))
        await esperar()

    assert leer(ts.IngestaSuricata(f, poll_interval=0.02), acciones) == ["198.51.100.3"]


def test_ingesta_ignora_json_invalido(tmp_path: Path) -> None:
    f = tmp_path / "eve.json"
    f.write_text("")

    async def acciones(esperar) -> None:
        await esperar()
        with f.open("a") as fh:
            fh.write("esto no es json\n" + linea(alerta("198.51.100.4")))
        await esperar()

    assert leer(ts.IngestaSuricata(f, poll_interval=0.02), acciones) == ["198.51.100.4"]


# ── TacticalSOC ────────────────────────────────────────────────────────
def test_evento_mal_formado_no_tumba_el_soc() -> None:
    spy, soc, _ = correr_soc([
        {"event_type": "alert", "src_ip": "1.1.1.1", "alert": "texto"},
        "ni siquiera es un dict",
        alerta("203.0.113.5"),
    ])
    assert spy.ips == ["1.1.1.1", "203.0.113.5"] or spy.ips == ["203.0.113.5"]
    assert "203.0.113.5" in spy.ips


@pytest.mark.parametrize("ip", [3232235876, None, ["1.2.3.4"], "no-es-ip", "", "1.2.3.4; reboot"])
def test_src_ip_que_no_es_una_ip_valida_se_descarta(ip: Any) -> None:
    spy, soc, _ = correr_soc([alerta(ip)])
    assert spy.ips == []
    assert soc.estadisticas["ip_invalida"] == 1


def test_ips_protegidas_se_comparan_en_forma_canonica() -> None:
    regla = ts.ReglaRespuesta(dry_run=False, cooldown_seg=0,
                              ips_protegidas=frozenset({"::1", "10.0.0.1"}))
    spy, soc, _ = correr_soc([alerta("0:0:0:0:0:0:0:1"), alerta("::ffff:10.0.0.1"),
                              alerta("203.0.113.5")], regla)
    assert spy.ips == ["203.0.113.5"]
    assert soc.estadisticas["protegidas"] == 2


def test_si_falla_el_aviso_visual_igual_se_responde() -> None:
    def roto(ev: dict[str, Any]) -> None:
        raise RuntimeError("fallo al pintar")
    spy, soc, _ = correr_soc([alerta("203.0.113.7")], on_alerta=roto)
    assert spy.ips == ["203.0.113.7"]


def test_severidad_invalida_o_baja_no_responde() -> None:
    spy, soc, _ = correr_soc([alerta("203.0.113.1", sev=3), alerta("203.0.113.2", sev="x")])
    assert spy.ips == []
    assert soc.estadisticas["bajo_umbral"] == 2


def test_cooldown_por_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    import time as _time

    class RelojFalso:                 # solo para el módulo del SOC (no para asyncio)
        monotonic = staticmethod(lambda: 5.0)   # equipo recién arrancado

        def __getattr__(self, nombre: str) -> Any:
            return getattr(_time, nombre)

    monkeypatch.setattr(ts, "time", RelojFalso())
    regla = ts.ReglaRespuesta(dry_run=False, cooldown_seg=30)
    spy, soc, _ = correr_soc([alerta("203.0.113.1"), alerta("203.0.113.1"),
                              alerta("203.0.113.2")], regla)
    # La primera alerta NO se descarta aunque monotonic() sea < cooldown.
    assert spy.ips == ["203.0.113.1", "203.0.113.2"]
    assert soc.estadisticas["cooldown"] == 1


# ── IP críticas ────────────────────────────────────────────────────────
def test_normalizar_ip() -> None:
    assert normalizar_ip("0:0:0:0:0:0:0:1") == "::1"
    assert normalizar_ip("::ffff:10.0.0.1") == "10.0.0.1"
    assert normalizar_ip("fe80::1%eth0") == "fe80::1"
    assert normalizar_ip(3232235876) is None and normalizar_ip("x") is None


def test_descubrir_ips_criticas(tmp_path: Path) -> None:
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("# comentario\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\n")
    salidas = {
        ("ip", "-j", "addr"): json.dumps(
            [{"addr_info": [{"local": "192.168.1.50"}, {"local": "fe80::1%wlan0"}]}]),
        ("ip", "-j", "-4", "route", "show", "default"): json.dumps(
            [{"dst": "default", "gateway": "192.168.1.1"}]),
        ("ip", "-j", "-6", "route", "show", "default"): "[]",
    }
    ips = descubrir_ips_criticas(lambda a: salidas[tuple(a)], resolv)
    assert ips == {"192.168.1.50", "fe80::1", "192.168.1.1", "1.1.1.1", "2606:4700:4700::1111"}


def test_descubrir_ips_criticas_tolera_que_falte_todo(tmp_path: Path) -> None:
    def falla(args: list[str]) -> str:
        raise FileNotFoundError
    assert descubrir_ips_criticas(falla, tmp_path / "no-existe") == set()


# ── AsyncRuntime / SOCManager ─────────────────────────────────────────
def test_runtime_expone_el_error_de_una_tarea() -> None:
    rt = AsyncRuntime()
    rt.iniciar()
    try:
        async def revienta() -> None:
            raise ValueError("boom")
        rt.lanzar_tarea("t", revienta)
        for _ in range(50):
            if rt.error_de("t"):
                break
            asyncio.run(asyncio.sleep(0.02))
        assert isinstance(rt.error_de("t"), ValueError)
    finally:
        rt.detener()


def _manager(tmp_path: Path):
    consola = Console(record=True, width=120, force_terminal=False)
    sent = types.SimpleNamespace(console=consola, workspace=tmp_path, operator_id="op-test",
                                 log=types.SimpleNamespace(info=lambda *a, **k: None))
    rt = AsyncRuntime()
    return SOCManager(sent, rt), rt, consola


def test_soc_arranca_en_dry_run_y_el_estado_muestra_contadores(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(ts, "register_evidence", lambda **k: None)
    mgr, rt, consola = _manager(tmp_path)
    try:
        mgr.iniciar(dry_run=True, simular=True)         # recorre todo el arranque
        for _ in range(100):
            if mgr._soc is not None:
                break
            asyncio.run(asyncio.sleep(0.02))
        mgr.estado()
        out = consola.export_text()
        assert "DRY-RUN" in out and "protegidas automáticamente" in out
        assert "alertas:" in out and "respondidas:" in out
    finally:
        rt.detener()


def test_estado_informa_si_el_soc_murio_por_un_error(tmp_path: Path) -> None:
    mgr, rt, consola = _manager(tmp_path)
    rt.iniciar()
    try:
        async def revienta() -> None:
            raise RuntimeError("falló la ingesta")
        rt.lanzar_tarea(SOCManager.NOMBRE_TAREA, revienta)
        for _ in range(50):
            if rt.error_de(SOCManager.NOMBRE_TAREA):
                break
            asyncio.run(asyncio.sleep(0.02))
        mgr.estado()
        assert "Se detuvo por un error" in consola.export_text()
    finally:
        rt.detener()


def test_aviso_si_falta_eve_json(tmp_path: Path) -> None:
    mgr, rt, consola = _manager(tmp_path)
    try:
        mgr.iniciar(ruta_eve_json=str(tmp_path / "no-existe.json"), dry_run=True)
        assert "no existe todavía" in consola.export_text()
    finally:
        rt.detener()


def test_aviso_visual_no_rompe_con_corchetes_en_la_firma(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(ts, "register_evidence", lambda **k: None)
    mgr, rt, consola = _manager(tmp_path)
    f = tmp_path / "eve.json"
    f.write_text("")
    try:
        mgr.iniciar(ruta_eve_json=str(f), dry_run=True)
        asyncio.run(asyncio.sleep(0.4))
        with f.open("a") as fh:
            fh.write(linea(alerta("203.0.113.9", firma="ET POLICY [/etc/passwd] [PTsecurity]")))
        for _ in range(100):
            if mgr._soc is not None and mgr._soc.estadisticas["alertas"]:
                break
            asyncio.run(asyncio.sleep(0.05))
        out = consola.export_text()
        assert "[/etc/passwd]" in out and "[SOC]" in out
        assert mgr._soc.estadisticas["errores"] == 0
    finally:
        rt.detener()
