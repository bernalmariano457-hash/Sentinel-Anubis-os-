"""Firewall del kernel (nftables) con anti-flapping.

Antes el bloqueo era ``iptables -A INPUT -s <ip> -j DROP`` por cada alerta:
reglas duplicadas, sin caducidad y con el cooldown solo en la memoria de
Python (se perdía al reiniciar). Aquí el anti-flapping vive en el kernel:

* Las IP bloqueadas están en un *set* de nftables con ``timeout``: el propio
  kernel las libera al caducar, aunque Python haya muerto.
* Bloquear es idempotente: si la IP ya está en el set no se toca (ni se
  duplican reglas ni se reinicia el temporizador).
* Las alertas que siguen llegando mientras la IP está bloqueada (Suricata
  ve el tráfico antes que netfilter) no cuentan como reincidencia.
* Si una IP vuelve a atacar tras caducar su bloqueo, el siguiente dura más
  (escalado exponencial hasta un máximo), así no entra y sale en bucle.
* Las IP protegidas también se aplican en el kernel (``accept`` antes del
  ``drop``), no solo como filtro en Python.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("apex_sentinel_soc")

TABLA = "sentinel_soc"
CADENA = "entrada"
FAMILIA = "inet"


def normalizar_ip(valor: Any) -> str | None:
    """Forma canónica de una IP, o None si no es una cadena con una IP válida.

    Evita que una IP protegida se "salte" con otra escritura de la misma
    dirección (IPv6 larga, ``::ffff:10.0.0.1``, ``fe80::1%eth0``…) y que un
    número JSON (``3232235876``) se tome como IP.
    """
    if not isinstance(valor, str):
        return None
    try:
        ip = ipaddress.ip_address(valor.strip().split("%", 1)[0])
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def descubrir_ips_criticas(
    ejecutar: Callable[[list[str]], str] | None = None,
    resolv_conf: Path = Path("/etc/resolv.conf"),
) -> set[str]:
    """IP propias, puertas de enlace y servidores DNS.

    Un atacante puede falsificar el origen de un paquete con la IP de tu
    router; si el SOC la bloqueara te dejaría sin red. Se protegen siempre.
    Todo es "mejor esfuerzo": si algo no está disponible simplemente se omite.
    """

    def _por_defecto(args: list[str]) -> str:
        return subprocess.run(
            args, capture_output=True, text=True, timeout=5, check=False
        ).stdout

    run = ejecutar or _por_defecto
    halladas: set[str] = set()

    def _anadir(valor: Any) -> None:
        ip = normalizar_ip(valor)
        if ip:
            halladas.add(ip)

    try:
        for iface in json.loads(run(["ip", "-j", "addr"]) or "[]"):
            for info in iface.get("addr_info", []):
                _anadir(info.get("local"))
    except (OSError, ValueError, subprocess.SubprocessError, AttributeError, TypeError):
        pass
    for familia in (["-4"], ["-6"]):
        try:
            for ruta in json.loads(
                run(["ip", "-j", *familia, "route", "show", "default"]) or "[]"
            ):
                _anadir(ruta.get("gateway"))
        except (
            OSError,
            ValueError,
            subprocess.SubprocessError,
            AttributeError,
            TypeError,
        ):
            pass
    try:
        for linea in resolv_conf.read_text(
            encoding="utf-8", errors="ignore"
        ).splitlines():
            partes = linea.split()
            if len(partes) >= 2 and partes[0] == "nameserver":
                _anadir(partes[1])
    except OSError:
        pass
    return halladas


class FirewallError(RuntimeError):
    """Fallo al hablar con nftables (no instalado, sin permisos, etc.)."""


@dataclass(frozen=True)
class PoliticaBloqueo:
    base_seg: int = 300  # primer bloqueo: 5 min
    max_seg: int = 86_400  # tope: 24 h
    factor: int = 3  # 5 min -> 15 min -> 45 min -> ...
    ventana_reincidencia_seg: int = 86_400  # sin ataques en este tiempo se olvida

    def duracion(self, reincidencias: int) -> int:
        n = max(1, reincidencias)
        return int(min(self.base_seg * (self.factor ** (n - 1)), self.max_seg))


@dataclass(frozen=True)
class ResultadoBloqueo:
    ip: str
    accion: str  # "bloqueada" | "ya_bloqueada" | "simulada"
    duracion_seg: int | None = None
    reincidencias: int = 0

    def como_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "accion": self.accion,
            "duracion_seg": self.duracion_seg,
            "reincidencias": self.reincidencias,
        }


Runner = Callable[[list[str], str | None], "subprocess.CompletedProcess[str]"]


def _runner_por_defecto(
    args: list[str], entrada: str | None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        input=entrada,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


@dataclass
class KernelFirewall:
    politica: PoliticaBloqueo = field(default_factory=PoliticaBloqueo)
    runner: Runner = _runner_por_defecto
    usar_sudo: bool | None = None  # None = automático (sudo si no eres root)

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        # ip -> (reincidencias, instante del último bloqueo)
        self._historial: dict[str, tuple[int, float]] = {}
        if self.usar_sudo is None:
            geteuid = getattr(os, "geteuid", None)
            self.usar_sudo = bool(geteuid and geteuid() != 0)

    # ── utilidades ───────────────────────────────────────────────────────
    @staticmethod
    def disponible() -> bool:
        return shutil.which("nft") is not None

    @staticmethod
    def _parsear_ip(valor: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        if not isinstance(valor, str):
            raise FirewallError(f"IP inválida: {valor!r}")
        try:
            ip = ipaddress.ip_address(valor.strip())
        except ValueError as exc:
            raise FirewallError(f"IP inválida: {valor!r}") from exc
        # Nunca bloquear algo que pueda dejarte sin acceso a ti mismo.
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise FirewallError(f"IP no bloqueable (loopback/any/multicast): {ip}")
        return ip

    @staticmethod
    def _set_para(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        return "bloqueadas_v4" if ip.version == 4 else "bloqueadas_v6"

    def _nft(
        self, *args: str, entrada: str | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        cmd = (["sudo", "-n"] if self.usar_sudo else []) + ["nft", *args]
        try:
            res = self.runner(cmd, entrada)
        except FileNotFoundError as exc:
            raise FirewallError(
                "nft no está instalado (sudo apt install nftables)"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise FirewallError("nft no respondió a tiempo") from exc
        if res.returncode != 0:
            detalle = (res.stderr or res.stdout or "").strip()
            bajo = detalle.lower()
            # Fallos de permisos: nunca son un resultado "esperado" (p. ej.
            # IP no encontrada), así que se elevan aunque check=False.
            if "password" in bajo or "a terminal is required" in bajo:
                raise FirewallError(
                    f"sudo pide contraseña para nft — configura NOPASSWD ({detalle})"
                )
            if "not permitted" in bajo or "permission denied" in bajo:
                raise FirewallError(f"sin permisos para nft: {detalle}")
            if check:
                raise FirewallError(f"nft {' '.join(args)} falló: {detalle}")
        return res

    # ── preparación de la tabla ──────────────────────────────────────────
    def asegurar_tabla(self, ips_protegidas: Iterable[str] = ()) -> None:
        """Crea/actualiza la tabla en el kernel. Es idempotente: se puede
        llamar en cada arranque sin duplicar reglas ni perder los bloqueos
        vigentes (solo se rehacen las reglas y la lista de protegidas)."""
        v4: list[str] = []
        v6: list[str] = []
        for crudo in ips_protegidas:
            canon = normalizar_ip(crudo)
            if canon is None:
                logger.warning("IP protegida ignorada (inválida): %r", crudo)
                continue
            destino = v4 if ipaddress.ip_address(canon).version == 4 else v6
            if canon not in destino:
                destino.append(canon)

        t = f"{FAMILIA} {TABLA}"
        lineas = [
            f"add table {t}",
            f"add set {t} protegidas_v4 {{ type ipv4_addr; flags interval; }}",
            f"add set {t} protegidas_v6 {{ type ipv6_addr; flags interval; }}",
            f"add set {t} bloqueadas_v4 {{ type ipv4_addr; flags timeout; }}",
            f"add set {t} bloqueadas_v6 {{ type ipv6_addr; flags timeout; }}",
            f"add chain {t} {CADENA} {{ type filter hook input priority -10; policy accept; }}",
            f"flush chain {t} {CADENA}",
            f"add rule {t} {CADENA} ip saddr @protegidas_v4 accept",
            f"add rule {t} {CADENA} ip6 saddr @protegidas_v6 accept",
            f"add rule {t} {CADENA} ip saddr @bloqueadas_v4 counter drop",
            f"add rule {t} {CADENA} ip6 saddr @bloqueadas_v6 counter drop",
            f"flush set {t} protegidas_v4",
            f"flush set {t} protegidas_v6",
        ]
        if v4:
            lineas.append(f"add element {t} protegidas_v4 {{ {', '.join(v4)} }}")
        if v6:
            lineas.append(f"add element {t} protegidas_v6 {{ {', '.join(v6)} }}")

        # `nft -f -` aplica todo como una sola transacción atómica.
        self._nft("-f", "-", entrada="\n".join(lineas) + "\n")
        logger.info(
            "Tabla nftables %s lista (%d IP protegidas).", TABLA, len(v4) + len(v6)
        )

    # ── consulta ─────────────────────────────────────────────────────────
    def tabla_existe(self) -> bool:
        res = self._nft("list", "table", FAMILIA, TABLA, check=False)
        return res.returncode == 0

    def esta_bloqueada(self, ip: str) -> bool:
        obj = self._parsear_ip(ip)
        res = self._nft(
            "get",
            "element",
            FAMILIA,
            TABLA,
            self._set_para(obj),
            f"{{ {obj} }}",
            check=False,
        )
        return res.returncode == 0

    def listar(self) -> list[dict[str, Any]]:
        """Bloqueos vigentes en el kernel, con los segundos que les quedan."""
        salida: list[dict[str, Any]] = []
        for nombre in ("bloqueadas_v4", "bloqueadas_v6"):
            res = self._nft("-j", "list", "set", FAMILIA, TABLA, nombre, check=False)
            if res.returncode != 0 or not res.stdout.strip():
                continue
            try:
                datos = json.loads(res.stdout)
            except json.JSONDecodeError:
                continue
            for item in datos.get("nftables", []):
                for elem in item.get("set", {}).get("elem", []):
                    e = (
                        elem.get("elem", elem)
                        if isinstance(elem, dict)
                        else {"val": elem}
                    )
                    salida.append(
                        {
                            "ip": e.get("val"),
                            "restan_seg": e.get("expires"),
                            "total_seg": e.get("timeout"),
                        }
                    )
        return salida

    # ── acciones ─────────────────────────────────────────────────────────
    def bloquear(self, ip: str) -> ResultadoBloqueo:
        obj = self._parsear_ip(ip)
        ip_txt = str(obj)
        with self._lock:
            # 1) Ya bloqueada: no tocar nada y NO contarla como reincidencia.
            if self.esta_bloqueada(ip_txt):
                return ResultadoBloqueo(ip_txt, "ya_bloqueada")

            # 2) Reincidencia: si volvió tras caducar el bloqueo, dura más.
            ahora = time.monotonic()
            previas, ultimo = self._historial.get(ip_txt, (0, 0.0))
            if previas and ahora - ultimo > self.politica.ventana_reincidencia_seg:
                previas = 0
            reincidencias = previas + 1
            duracion = self.politica.duracion(reincidencias)

            self._nft(
                "add",
                "element",
                FAMILIA,
                TABLA,
                self._set_para(obj),
                f"{{ {ip_txt} timeout {duracion}s }}",
            )
            self._historial[ip_txt] = (reincidencias, ahora)
        logger.info(
            "IP %s bloqueada en el kernel %ds (reincidencia #%d).",
            ip_txt,
            duracion,
            reincidencias,
        )
        return ResultadoBloqueo(ip_txt, "bloqueada", duracion, reincidencias)

    def desbloquear(self, ip: str) -> bool:
        obj = self._parsear_ip(ip)
        res = self._nft(
            "delete",
            "element",
            FAMILIA,
            TABLA,
            self._set_para(obj),
            f"{{ {obj} }}",
            check=False,
        )
        with self._lock:
            self._historial.pop(str(obj), None)
        return res.returncode == 0

    def vaciar(self) -> None:
        """Quita todos los bloqueos (no borra la tabla)."""
        for nombre in ("bloqueadas_v4", "bloqueadas_v6"):
            self._nft("flush", "set", FAMILIA, TABLA, nombre, check=False)
        with self._lock:
            self._historial.clear()

    def eliminar_tabla(self) -> None:
        """Desmonta todo (reglas, sets y bloqueos)."""
        self._nft("delete", "table", FAMILIA, TABLA, check=False)
        with self._lock:
            self._historial.clear()
