"""Pruebas del firewall del kernel con un nft simulado (no requiere root)."""
from __future__ import annotations

import json
import re
import subprocess

import pytest

from core.kernel_firewall import (
    FirewallError, KernelFirewall, PoliticaBloqueo,
)


class NftFalso:
    """Imita lo justo de nft: sets con elementos y el código de salida."""

    def __init__(self) -> None:
        self.sets: dict[str, dict[str, int]] = {"bloqueadas_v4": {}, "bloqueadas_v6": {}}
        self.llamadas: list[list[str]] = []
        self.scripts: list[str] = []
        self.tabla = True
        self.error: str | None = None   # simula fallo de sudo/permisos

    def __call__(self, args: list[str], entrada: str | None):
        self.llamadas.append(args)
        a = args[1:] if args[0] == "sudo" else args
        a = a[1:] if a[0] == "nft" else a
        if self.error:
            return subprocess.CompletedProcess(args, 1, "", self.error)
        ok = subprocess.CompletedProcess(args, 0, "", "")
        no = subprocess.CompletedProcess(args, 1, "", "No such file or directory")
        if a[:2] == ["-f", "-"]:
            self.scripts.append(entrada or "")
            return ok
        if a[:2] in (["get", "element"], ["delete", "element"]):
            ip = re.search(r"\{ (\S+)", a[-1]).group(1)
            presente = ip in self.sets[a[4]]
            if a[0] == "delete" and presente:
                del self.sets[a[4]][ip]
            return ok if presente else no
        if a[:2] == ["add", "element"]:
            m = re.match(r"\{ (\S+) timeout (\d+)s \}", a[-1])
            self.sets[a[4]][m.group(1)] = int(m.group(2))
            return ok
        if a[:2] == ["list", "table"]:
            return ok if self.tabla else no
        if a[:2] == ["flush", "set"]:
            self.sets[a[4]].clear()
            return ok
        if a[0] == "-j":
            elem = [{"elem": {"val": ip, "timeout": t, "expires": t}}
                    for ip, t in self.sets[a[-1]].items()]
            doc = {"nftables": [{"set": {"name": a[-1], "elem": elem}}]}
            return subprocess.CompletedProcess(args, 0, json.dumps(doc), "")
        return ok

    def caducar(self, ip: str) -> None:
        for s in self.sets.values():
            s.pop(ip, None)


@pytest.fixture()
def nft() -> NftFalso:
    return NftFalso()


@pytest.fixture()
def fw(nft: NftFalso) -> KernelFirewall:
    return KernelFirewall(politica=PoliticaBloqueo(base_seg=300, max_seg=3000, factor=3),
                          runner=nft, usar_sudo=False)


def test_politica_escala_y_respeta_el_maximo() -> None:
    p = PoliticaBloqueo(base_seg=300, max_seg=3000, factor=3)
    assert [p.duracion(n) for n in (1, 2, 3, 4)] == [300, 900, 2700, 3000]


def test_primer_bloqueo_usa_duracion_base(fw: KernelFirewall, nft: NftFalso) -> None:
    r = fw.bloquear("203.0.113.9")
    assert (r.accion, r.duracion_seg, r.reincidencias) == ("bloqueada", 300, 1)
    assert nft.sets["bloqueadas_v4"] == {"203.0.113.9": 300}


def test_bloquear_es_idempotente_y_no_cuenta_reincidencia(fw: KernelFirewall, nft: NftFalso) -> None:
    fw.bloquear("203.0.113.9")
    r = fw.bloquear("203.0.113.9")
    assert (r.accion, r.reincidencias) == ("ya_bloqueada", 0)
    assert sum(1 for c in nft.llamadas if "add" in c and "element" in c) == 1


def test_reincidente_tras_caducar_recibe_bloqueo_mas_largo(fw: KernelFirewall, nft: NftFalso) -> None:
    fw.bloquear("203.0.113.9")
    nft.caducar("203.0.113.9")           # el kernel lo liberó
    r = fw.bloquear("203.0.113.9")
    assert (r.duracion_seg, r.reincidencias) == (900, 2)


def test_ipv6_va_al_set_v6(fw: KernelFirewall, nft: NftFalso) -> None:
    fw.bloquear("2001:db8::bad")
    assert "2001:db8::bad" in nft.sets["bloqueadas_v6"]


@pytest.mark.parametrize("malo", [
    "1.2.3.4; reboot", "$(id)", "1.2.3.4 timeout 0s", "127.0.0.1",
    "0.0.0.0", "224.0.0.1", "::1", "",
])
def test_entradas_peligrosas_no_llegan_a_nft(fw: KernelFirewall, nft: NftFalso, malo: str) -> None:
    with pytest.raises(FirewallError):
        fw.bloquear(malo)
    assert nft.llamadas == []


def test_desbloquear_y_listar(fw: KernelFirewall, nft: NftFalso) -> None:
    fw.bloquear("203.0.113.9")
    assert [x["ip"] for x in fw.listar()] == ["203.0.113.9"]
    assert fw.desbloquear("203.0.113.9") is True
    assert fw.desbloquear("203.0.113.9") is False


def test_asegurar_tabla_aplica_protegidas_en_una_transaccion(fw: KernelFirewall, nft: NftFalso) -> None:
    fw.asegurar_tabla(["127.0.0.1", "10.0.0.5", "fe80::1", "basura"])
    assert len(nft.scripts) == 1
    s = nft.scripts[0]
    assert "flush chain inet sentinel_soc entrada" in s      # sin reglas duplicadas
    assert "protegidas_v4 { 127.0.0.1, 10.0.0.5 }" in s
    assert "protegidas_v6 { fe80::1 }" in s
    assert "basura" not in s


def test_usa_sudo_sin_contrasena_si_no_eres_root(nft: NftFalso) -> None:
    fw = KernelFirewall(runner=nft, usar_sudo=True)
    fw.bloquear("203.0.113.9")
    assert all(c[:2] == ["sudo", "-n"] for c in nft.llamadas)


def test_nft_no_instalado_da_error_claro() -> None:
    def runner(args, entrada):
        raise FileNotFoundError
    with pytest.raises(FirewallError, match="no está instalado"):
        KernelFirewall(runner=runner, usar_sudo=False).bloquear("203.0.113.9")


def test_tabla_existe(fw: KernelFirewall, nft: NftFalso) -> None:
    assert fw.tabla_existe() is True
    nft.tabla = False
    assert fw.tabla_existe() is False


@pytest.mark.parametrize("mensaje", [
    "sudo: a password is required",
    "sudo: a terminal is required to read the password",
    "Error: Operation not permitted",
])
def test_errores_de_permisos_no_se_disfrazan_de_no_encontrado(
        fw: KernelFirewall, nft: NftFalso, mensaje: str) -> None:
    nft.error = mensaje
    with pytest.raises(FirewallError):
        fw.esta_bloqueada("203.0.113.9")     # usa check=False internamente
    with pytest.raises(FirewallError):
        fw.desbloquear("203.0.113.9")
    with pytest.raises(FirewallError):
        fw.tabla_existe()


# ── comandos "soc bloqueos" / "soc desbloquear" ─────────────────────────
import types  # noqa: E402

from rich.console import Console  # noqa: E402

from core.soc_manager import SOCManager  # noqa: E402


@pytest.fixture()
def soc(fw: KernelFirewall, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(KernelFirewall, "disponible", staticmethod(lambda: True))
    consola = Console(record=True, width=100, force_terminal=False)
    logs: list[str] = []
    sentinel = types.SimpleNamespace(
        console=consola, log=types.SimpleNamespace(info=lambda m, *a: logs.append(m)))
    mgr = SOCManager(sentinel, runtime=None)  # type: ignore[arg-type]
    mgr._fw = fw
    mgr.salida = lambda: consola.export_text()          # type: ignore[attr-defined]
    mgr.logs = logs                                      # type: ignore[attr-defined]
    return mgr


def test_bloqueos_sin_tabla(soc, nft: NftFalso) -> None:
    nft.tabla = False
    soc.bloqueos()
    assert "Aún no hay bloqueos" in soc.salida()


def test_bloqueos_vacio(soc) -> None:
    soc.bloqueos()
    assert "No hay IP bloqueadas" in soc.salida()


def test_bloqueos_lista_ip_y_tiempos(soc, fw: KernelFirewall) -> None:
    fw.bloquear("203.0.113.9")
    soc.bloqueos()
    out = soc.salida()
    assert "203.0.113.9" in out and "5m 00s" in out


def test_desbloquear_ip_y_reinicia_escalado(soc, fw: KernelFirewall, nft: NftFalso) -> None:
    fw.bloquear("203.0.113.9")
    soc.desbloquear(["203.0.113.9"])
    assert "desbloqueada" in soc.salida()
    assert fw.bloquear("203.0.113.9").reincidencias == 1      # historial limpio
    assert any("desbloqueada manualmente" in m for m in soc.logs)


def test_desbloquear_ip_que_no_estaba(soc) -> None:
    soc.desbloquear(["203.0.113.50"])
    assert "no estaba bloqueada" in soc.salida()


def test_desbloquear_ip_invalida_no_ejecuta_nada(soc, nft: NftFalso) -> None:
    soc.desbloquear(["1.2.3.4; reboot"])
    assert "IP inválida" in soc.salida()
    assert nft.llamadas == []


def test_desbloquear_sin_argumentos_muestra_uso(soc) -> None:
    soc.desbloquear([])
    assert "Uso: soc desbloquear" in soc.salida()


def test_desbloquear_todo_pide_confirmacion(soc, fw: KernelFirewall, monkeypatch) -> None:
    fw.bloquear("203.0.113.9")
    fw.bloquear("203.0.113.10")
    monkeypatch.setattr(soc._sentinel.console, "input", lambda *a, **k: "n")
    soc.desbloquear(["--todo"])
    assert len(fw.listar()) == 2 and "Cancelado" in soc.salida()
    monkeypatch.setattr(soc._sentinel.console, "input", lambda *a, **k: "s")
    soc.desbloquear(["--todo"])
    assert fw.listar() == [] and "2 bloqueos eliminados" in soc.salida()


def test_bloqueos_muestra_error_de_sudo(soc, nft: NftFalso) -> None:
    nft.error = "sudo: a password is required"
    soc.bloqueos()
    assert "NOPASSWD" in soc.salida()
