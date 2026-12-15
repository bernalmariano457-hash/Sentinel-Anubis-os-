from __future__ import annotations

import argparse
import contextlib
import csv
import ipaddress
import json
import math
import os
import random
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

import requests
from rich import box
from rich.align import Align
from rich.console import Console, ConsoleOptions, Group, RenderResult
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

try:
    from scapy.all import Dot11, Dot11Elt
    from scapy.all import sniff as scapy_sniff
    from scapy.layers.inet import IP as ScapyIP

    _SCAPY_OK = True
except ImportError:
    _SCAPY_OK = False
    ScapyIP = None

try:
    import geoip2.database

    _GEOIP2_OK = True
except ImportError:
    _GEOIP2_OK = False

# CONSTANTES

TIMEOUT_TARGET = 30
GEO_CACHE_TTL = 3600
MAX_LOG_LINES = 8
RADAR_RADIUS = 14
MAP_ANCHO = 72
MAP_ALTO = 24

WORLD_MAP = [
    "                                                                        ",
    "      .::::::.         .:::.        .:.     .::.    .:::.               ",
    "    .:::::::::::.    .::::::::.   .:::::. .:::::::.:::::::.             ",
    "  .:::::::::::::::.:::::::::::::::::::::::::::::::::::::::::::.         ",
    " ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::.      ",
    " ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::     ",
    "  :::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::.    ",
    "   ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::.    ",
    "   .::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::    ",
    "    :::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::.    ",
    "    .:::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::.     ",
    "     ::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::.      ",
    "      .:::::::::::::::::::::::::::::::::::::::::::::::::::::::::.       ",
    "       .:::::::::::::::::::::::::::::::::::::::::::::::::::::::.        ",
    "        .:::::::::::::::::::::::::::::::::::::::::::::::::::::.         ",
    "         .::::::::::::::::::::::::::::::::::::::::::::::::::.           ",
    "           .:::::::::::::::::::::::::::::::::::::::::::::::.            ",
    "             .::::::::::::::::::::::::::::::::::::::::::::              ",
    "               .::::::::::::::::::::::::::::::::::::::::               ",
    "                 .:::::::::::::::::::::::::::::::::::.                 ",
    "                    .::::::::::::::::::::::::::::.                     ",
    "                        .::::::::::::::::::::.                         ",
    "                              .:::::::.                                ",
    "                                                                        ",
]


@dataclass
class Dispositivo:
    mac: str
    ssid: str = "Oculto"
    vendor: str = "Desconocido"
    rssi: int = -90
    angle: float = field(default_factory=lambda: random.uniform(0, 2 * math.pi))
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    paquetes: int = 0
    mac_aleatoria: bool = False

    @property
    def activo(self) -> bool:
        return (time.time() - self.last_seen) < TIMEOUT_TARGET

    @property
    def nivel_amenaza(self) -> str:
        if self.rssi > -45:
            return "CRITICO"
        if self.rssi > -60:
            return "ALTO"
        if self.rssi > -75:
            return "MEDIO"
        return "BAJO"

    @property
    def color_amenaza(self) -> str:
        return {
            "CRITICO": "red",
            "ALTO": "yellow",
            "MEDIO": "cyan",
            "BAJO": "dim green",
        }[self.nivel_amenaza]

    @property
    def distancia_visual(self) -> int:
        return max(1, min(RADAR_RADIUS, (abs(self.rssi) - 25) // 4))


@dataclass
class GeoIP:
    ip: str
    ciudad: str = "Desconocida"
    pais: str = "??"
    lat: float = 0.0
    lon: float = 0.0
    org: str = ""
    isp: str = ""
    tipo: str = "active"
    ts: float = field(default_factory=time.time)

    @property
    def expirado(self) -> bool:
        return (time.time() - self.ts) > GEO_CACHE_TTL


OUI: dict[str, str] = {
    "8C:64:A2": "Apple",
    "3C:D9:2B": "Apple",
    "00:17:F2": "Apple",
    "58:CB:52": "Samsung",
    "90:7A:58": "Samsung",
    "B0:72:BF": "Samsung",
    "D8:24:BD": "Huawei",
    "00:E0:FC": "Huawei",
    "6C:4B:90": "Huawei",
    "64:16:7F": "Intel",
    "48:51:B7": "Intel",
    "A4:C3:F0": "Intel",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi 4",
    "E4:5F:01": "Raspberry Pi 5",
    "00:50:56": "VMware ESXi",
    "18:60:24": "Cisco",
    "00:1A:A0": "Dell",
    "FC:EC:DA": "Xiaomi",
    "64:09:80": "Xiaomi",
    "F4:60:E2": "Motorola",
    "78:02:F8": "OnePlus",
    "AC:37:43": "HTC",
}


class TokenBucket:
    def __init__(self, rate: float = 45, per: float = 60.0):
        self._capacity = rate
        self._tokens = rate
        self._rate = rate / per
        self._ts = time.monotonic()
        self._lock = threading.Lock()

    def consume(self, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                now = time.monotonic()
                self._tokens = min(
                    self._capacity, self._tokens + (now - self._ts) * self._rate
                )
                self._ts = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.1, remaining))


class GeoLocalizador:
    _API = "https://ip-api.com/json/{ip}?fields=status,city,country,countryCode,lat,lon,org,isp,query"

    def __init__(self, mmdb_path: str | None = None):
        self._cache: dict[str, GeoIP] = {}
        self._lock = threading.Lock()
        self._bucket = TokenBucket(rate=45, per=60.0)

        self._reader = None
        if mmdb_path and _GEOIP2_OK:
            path = Path(mmdb_path)
            if path.exists():
                try:
                    self._reader = geoip2.database.Reader(str(path))
                except Exception:
                    self._reader = None

    @staticmethod
    def es_publica(ip: str) -> bool:

        try:
            addr = ipaddress.ip_address(ip)
            return not (
                addr.is_private
                or addr.is_loopback
                or addr.is_reserved
                or addr.is_multicast
                or addr.is_unspecified
                or addr.is_link_local
            )
        except ValueError:
            return False

    def obtener(self, ip: str) -> GeoIP | None:

        with self._lock:
            cached = self._cache.get(ip)
            if cached and not cached.expirado:
                return cached

        if not self.es_publica(ip):
            return None

        threading.Thread(target=self._fetch, args=(ip,), daemon=True).start()
        return self._cache.get(ip)

    def _fetch(self, ip: str) -> None:
        if self._reader is not None:
            geo = self._fetch_local(ip)
            if geo:
                with self._lock:
                    self._cache[ip] = geo
                return

        if not self._bucket.consume():
            return
        try:
            r = requests.get(self._API.format(ip=ip), timeout=4)
            d = r.json()
            if d.get("status") == "success":
                geo = GeoIP(
                    ip=ip,
                    ciudad=d.get("city", "?"),
                    pais=d.get("countryCode", "??"),
                    lat=float(d.get("lat", 0)),
                    lon=float(d.get("lon", 0)),
                    org=d.get("org", ""),
                    isp=d.get("isp", ""),
                    tipo=self._clasificar(d.get("org", "")),
                )
                with self._lock:
                    self._cache[ip] = geo
        except Exception:
            pass

    def _fetch_local(self, ip: str) -> GeoIP | None:
        try:
            resp = self._reader.city(ip)
            return GeoIP(
                ip=ip,
                ciudad=resp.city.name or "?",
                pais=resp.country.iso_code or "??",
                lat=resp.location.latitude or 0.0,
                lon=resp.location.longitude or 0.0,
                org="",
                isp="",
                tipo="active",
            )
        except Exception:
            return None

    @staticmethod
    def _clasificar(org: str) -> str:
        sospechosos = [
            "hosting",
            "vps",
            "vpn",
            "tor",
            "proxy",
            "digitalocean",
            "linode",
            "vultr",
            "ovh",
            "hetzner",
        ]
        if any(s in org.lower() for s in sospechosos):
            return "warn"
        return "active"

    @property
    def cache(self) -> dict[str, GeoIP]:
        with self._lock:
            return dict(self._cache)


def _beep(n: int = 1) -> None:
    for _ in range(n):
        try:
            if os.system("which paplay > /dev/null 2>&1") == 0:
                os.system("paplay /usr/share/sounds/freedesktop/stereo/bell.oga &")
            else:
                print("\a", end="", flush=True)
        except Exception:
            print("\a", end="", flush=True)


class ExportadorSesion:
    @staticmethod
    def exportar(
        targets: dict[str, Dispositivo], geo_cache: dict[str, GeoIP]
    ) -> tuple[Path, Path]:
        ts = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
        base = Path(f"sentinel_sesion_{ts}")

        datos = {
            "timestamp": ts,
            "dispositivos": [
                {
                    "mac": d.mac,
                    "ssid": d.ssid,
                    "vendor": d.vendor,
                    "rssi": d.rssi,
                    "nivel": d.nivel_amenaza,
                    "mac_aleatoria": d.mac_aleatoria,
                    "paquetes": d.paquetes,
                    "first_seen": d.first_seen,
                    "last_seen": d.last_seen,
                }
                for d in targets.values()
            ],
            "geoips": [
                {
                    "ip": g.ip,
                    "ciudad": g.ciudad,
                    "pais": g.pais,
                    "lat": g.lat,
                    "lon": g.lon,
                    "org": g.org,
                    "isp": g.isp,
                    "tipo": g.tipo,
                    "ts": g.ts,
                }
                for g in geo_cache.values()
            ],
        }
        json_path = base.with_suffix(".json")
        json_path.write_text(json.dumps(datos, ensure_ascii=False, indent=2))

        csv_path = base.with_suffix(".csv")
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(
                f,
                fieldnames=[
                    "mac",
                    "ssid",
                    "vendor",
                    "rssi",
                    "nivel",
                    "mac_aleatoria",
                    "paquetes",
                    "first_seen",
                    "last_seen",
                ],
            )
            w.writeheader()
            for d in targets.values():
                w.writerow(
                    {
                        "mac": d.mac,
                        "ssid": d.ssid,
                        "vendor": d.vendor,
                        "rssi": d.rssi,
                        "nivel": d.nivel_amenaza,
                        "mac_aleatoria": d.mac_aleatoria,
                        "paquetes": d.paquetes,
                        "first_seen": d.first_seen,
                        "last_seen": d.last_seen,
                    }
                )

        return json_path, csv_path


_BRAILLE_BASE = 0x2800
_BRAILLE_BITS = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))

_C_GRID = "#1d4d2e"
_C_GRID_OUT = "#2f8f4e"
_C_RING_LABEL = "#4a9d68"
_C_SWEEP = "#b6ffcf"
_C_TRAIL = ("#3df27a", "#1fb554", "#128a3e", "#0b5d2a")
_C_NIVEL = {
    "CRITICO": "#ff3b3b",
    "ALTO": "#ffb000",
    "MEDIO": "#00d7ff",
    "BAJO": "#5fd787",
}

_SWEEP_PERIODO = 4.0


class _BrailleCanvas:

    def __init__(self, cols: int, rows: int) -> None:
        self.cols, self.rows = cols, rows
        self.w, self.h = cols * 2, rows * 4
        self._bits = [[0] * cols for _ in range(rows)]
        self._lvl = [[0] * cols for _ in range(rows)]
        self._sty = [[""] * cols for _ in range(rows)]

    def plot(self, x: float, y: float, lvl: int, style: str) -> None:
        xi, yi = round(x), round(y)
        if 0 <= xi < self.w and 0 <= yi < self.h:
            cx, cy = xi >> 1, yi >> 2
            self._bits[cy][cx] |= _BRAILLE_BITS[yi & 3][xi & 1]
            if lvl >= self._lvl[cy][cx]:
                self._lvl[cy][cx] = lvl
                self._sty[cy][cx] = style

    def line(
        self, x0: float, y0: float, x1: float, y1: float, lvl: int, style: str
    ) -> None:
        n = int(max(abs(x1 - x0), abs(y1 - y0))) + 1
        for i in range(n + 1):
            t = i / n
            self.plot(x0 + (x1 - x0) * t, y0 + (y1 - y0) * t, lvl, style)

    def circle(
        self, cx: float, cy: float, r: float, lvl: int, style: str, every: int = 1
    ) -> None:
        if r < 1:
            self.plot(cx, cy, lvl, style)
            return
        n = max(12, int(2 * math.pi * r))
        for i in range(0, n, every):
            a = 2 * math.pi * i / n
            self.plot(cx + r * math.cos(a), cy + r * math.sin(a), lvl, style)

    def disk(self, cx: float, cy: float, r: int, lvl: int, style: str) -> None:
        for dy in range(-r, r + 1):
            for dx in range(-r, r + 1):
                if dx * dx + dy * dy <= r * r + 1:
                    self.plot(cx + dx, cy + dy, lvl, style)

    def cells(self) -> list[list[list[str]]]:
        out: list[list[list[str]]] = []
        for y in range(self.rows):
            out.append(
                [
                    [
                        (
                            chr(_BRAILLE_BASE + self._bits[y][x])
                            if self._bits[y][x]
                            else " "
                        ),
                        self._sty[y][x],
                    ]
                    for x in range(self.cols)
                ]
            )
        return out


class _RadarView:

    def __init__(self, owner: RenderRadar, activos: dict[str, Dispositivo]) -> None:
        self._o = owner
        self._activos = activos

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        width = options.max_width
        rows = max(8, options.height or max(10, console.size.height - 4))
        canvas_cols = min(rows * 2, width)
        con_lateral = width >= canvas_cols + 30

        radar_txt = self._o._dibujar(canvas_cols, rows, self._activos)
        if not con_lateral:
            yield Align.center(radar_txt)
            return

        side = Group(
            self._o._tabla_lateral(self._activos, rows - 5),
            self._o._leyenda(),
        )
        grid = Table.grid(padding=(0, 2), expand=True)
        grid.add_column(width=canvas_cols)
        grid.add_column(ratio=1)
        grid.add_row(radar_txt, side)
        yield grid


class RenderRadar:

    SIMBOLO: ClassVar[dict[str, str]] = {
        "CRITICO": "◉",
        "ALTO": "●",
        "MEDIO": "○",
        "BAJO": "·",
    }

    def __init__(self, radius: int = RADAR_RADIUS):
        self.radius = radius
        self._barrido = 0.0

    def tick(self) -> None:
        self._barrido = self._angulo_barrido()

    @staticmethod
    def _angulo_barrido() -> float:
        return (time.monotonic() % _SWEEP_PERIODO) / _SWEEP_PERIODO * 2 * math.pi

    def _dibujar(self, cols: int, rows: int, activos: dict[str, Dispositivo]) -> Text:
        cv = _BrailleCanvas(cols, rows)
        cx, cy = cv.w / 2, cv.h / 2
        R = min(cv.w, cv.h) / 2 - 2
        sweep = self._angulo_barrido()
        self._barrido = sweep

        fracs = (0.25, 0.5, 0.75, 1.0)
        for f in fracs[:-1]:
            cv.circle(cx, cy, R * f, 1, _C_GRID, every=3)
        cv.circle(cx, cy, R, 1, _C_GRID_OUT)
        cv.line(cx - R, cy, cx + R, cy, 1, _C_GRID)
        cv.line(cx, cy - R, cx, cy + R, 1, _C_GRID)
        for deg in range(0, 360, 30):
            a = math.radians(deg)
            cv.line(
                cx + (R - 4) * math.cos(a),
                cy + (R - 4) * math.sin(a),
                cx + R * math.cos(a),
                cy + R * math.sin(a),
                1,
                _C_GRID_OUT,
            )

        for k in range(24):
            a = sweep - k * 0.03
            if k == 0:
                lvl, sty = 6, _C_SWEEP
            elif k < 5:
                lvl, sty = 5, _C_TRAIL[0]
            elif k < 11:
                lvl, sty = 4, _C_TRAIL[1]
            elif k < 17:
                lvl, sty = 3, _C_TRAIL[2]
            else:
                lvl, sty = 2, _C_TRAIL[3]
            cv.line(cx, cy, cx + R * math.cos(a), cy + R * math.sin(a), lvl, sty)

        # Dispositivos: brillan al pasar el barrido y se apagan después.
        blips: list[tuple[Dispositivo, float, float]] = []
        for dev in activos.values():
            dist = dev.distancia_visual / RADAR_RADIUS * R
            bx = cx + dist * math.cos(dev.angle)
            by = cy + dist * math.sin(dev.angle)
            nivel = dev.nivel_amenaza
            color = _C_NIVEL[nivel]
            edad = (
                ((sweep - dev.angle) % (2 * math.pi)) / (2 * math.pi) * _SWEEP_PERIODO
            )
            estilo = (
                f"bold {color}"
                if edad < 1.2
                else (color if edad < 2.6 else f"dim {color}")
            )
            cv.disk(bx, by, 3 if nivel == "CRITICO" else 2, 8, estilo)
            if edad < 0.9:
                cv.circle(bx, by, 5 + edad / 0.9 * 6, 7, color)
            blips.append((dev, bx, by))

        cv.disk(cx, cy, 1, 9, _C_SWEEP)

        celdas = cv.cells()

        ocupado: set[tuple[int, int]] = set()

        def poner(row: int, col: int, texto: str, estilo: str) -> bool:
            if not (0 <= row < rows) or col < 0 or col + len(texto) > cols:
                return False
            if any((row, col + i) in ocupado for i in range(len(texto) + 1)):
                return False
            for i, ch in enumerate(texto):
                celdas[row][col + i] = [ch, estilo]
                ocupado.add((row, col + i))
            return True

        for f in fracs:
            rssi = -round(25 + 4 * self.radius * f)
            poner(int((cy - R * f) // 4), int(cx // 2) + 1, str(rssi), _C_RING_LABEL)

        cercanos = sorted(
            (b for b in blips if b[0].nivel_amenaza in ("CRITICO", "ALTO")),
            key=lambda b: b[0].rssi,
            reverse=True,
        )[:4]
        for dev, bx, by in cercanos:
            nombre = dev.ssid if dev.ssid not in ("", "Oculto") else dev.mac[-8:]
            nombre = nombre[:12]
            fila, col = int(by // 4), int(bx // 2)
            sty = f"bold {_C_NIVEL[dev.nivel_amenaza]}"
            if not poner(fila, col + 3, nombre, sty):
                poner(fila, col - 3 - len(nombre), nombre, sty)

        # Compactar celdas contiguas del mismo estilo.
        txt = Text(no_wrap=True)
        for r, fila in enumerate(celdas):
            run, run_sty = "", None
            for ch, sty in fila:
                if sty == run_sty:
                    run += ch
                else:
                    if run:
                        txt.append(run, style=run_sty or "")
                    run, run_sty = ch, sty
            if run:
                txt.append(run, style=run_sty or "")
            if r < rows - 1:
                txt.append("\n")
        return txt

    def _tabla_lateral(self, activos: dict[str, Dispositivo], max_filas: int) -> Table:
        tb = Table(
            box=box.SIMPLE_HEAD,
            header_style="bold green",
            show_edge=False,
            expand=True,
            padding=(0, 1),
        )
        tb.add_column("", width=1, no_wrap=True)
        tb.add_column("SSID", ratio=1, no_wrap=True, overflow="ellipsis")
        tb.add_column("MAC", no_wrap=True, style="dim")
        tb.add_column("dBm", justify="right", no_wrap=True)
        orden = sorted(activos.values(), key=lambda d: d.rssi, reverse=True)
        for dev in orden[: max(1, max_filas)]:
            color = _C_NIVEL[dev.nivel_amenaza]
            tb.add_row(
                Text(self.SIMBOLO[dev.nivel_amenaza], style=f"bold {color}"),
                dev.ssid or "Oculto",
                dev.mac[-8:],
                Text(str(dev.rssi), style=color),
            )
        if len(orden) > max_filas:
            tb.add_row("", Text(f"+{len(orden) - max_filas} más…", style="dim"), "", "")
        if not orden:
            tb.add_row("", Text("sin señales…", style="dim"), "", "")
        return tb

    def _leyenda(self) -> Text:
        t = Text()
        t.append("\n")
        for nivel, rango in (
            ("CRITICO", "> -45"),
            ("ALTO", "> -60"),
            ("MEDIO", "> -75"),
            ("BAJO", "resto"),
        ):
            t.append(f" {self.SIMBOLO[nivel]} ", style=f"bold {_C_NIVEL[nivel]}")
            t.append(f"{nivel.lower():<8}", style=_C_NIVEL[nivel])
            t.append(f"{rango}\n", style="dim")
        t.append(" anillos = dBm aprox.", style="dim")
        return t

    def render(self, targets: dict[str, Dispositivo]) -> Panel:
        activos = {m: d for m, d in targets.items() if d.activo}
        n_criticos = sum(1 for d in activos.values() if d.nivel_amenaza == "CRITICO")
        sub = f"nodos: [green]{len(activos)}[/green]  críticos: [red]{n_criticos}[/red]"
        return Panel(
            _RadarView(self, activos),
            title="[bold green]◈ RADAR Wi-Fi[/bold green]",
            subtitle=sub,
            border_style="green",
            box=box.HEAVY,
        )


class RenderMapa:

    SIMBOLO_TIPO: ClassVar[dict[str, str]] = {"active": "●", "warn": "◆", "danger": "◉"}
    COLOR_TIPO: ClassVar[dict[str, str]] = {
        "active": "green",
        "warn": "yellow",
        "danger": "red",
    }

    def __init__(self, ancho: int = MAP_ANCHO, alto: int = MAP_ALTO):
        self.ancho = ancho
        self.alto = alto

    def _lat_lon_a_xy(self, lat: float, lon: float) -> tuple[int, int]:
        x = int((lon + 180) / 360 * self.ancho)
        y = int((90 - lat) / 180 * self.alto)
        x = max(0, min(self.ancho - 1, x))
        y = max(0, min(self.alto - 1, y))
        return x, y

    def render(self, geo_cache: dict[str, GeoIP]) -> Panel:
        mapa = [
            list(row.ljust(self.ancho)[: self.ancho]) for row in WORLD_MAP[: self.alto]
        ]

        marcadores: list[tuple[int, int, GeoIP]] = []
        for geo in geo_cache.values():
            if geo.lat == 0 and geo.lon == 0:
                continue
            x, y = self._lat_lon_a_xy(geo.lat, geo.lon)
            marcadores.append((x, y, geo))

        lines: list[Text] = []
        for row_idx, row in enumerate(mapa):
            line = Text()
            col_idx = 0
            while col_idx < len(row):
                marcador = next(
                    (m for m in marcadores if m[0] == col_idx and m[1] == row_idx), None
                )
                if marcador:
                    _, _, geo = marcador
                    sym = self.SIMBOLO_TIPO.get(geo.tipo, "●")
                    color = self.COLOR_TIPO.get(geo.tipo, "green")
                    line.append(sym, style=f"bold {color}")
                else:
                    ch = row[col_idx]
                    if ch in (":", "."):
                        line.append(ch, style="dim green")
                    else:
                        line.append(ch, style="")
                col_idx += 1
            lines.append(line)

        contenido = Text("\n").join(lines)
        n_warn = sum(1 for g in geo_cache.values() if g.tipo == "warn")
        n_danger = sum(1 for g in geo_cache.values() if g.tipo == "danger")
        sub = (
            f"IPs: [green]{len(geo_cache)}[/green]  "
            f"sospechosas: [yellow]{n_warn}[/yellow]  "
            f"peligrosas: [red]{n_danger}[/red]"
        )
        return Panel(
            contenido,
            title="[bold green]◈ MAPA DE GEOLOCALIZACIÓN[/bold green]",
            subtitle=sub,
            border_style="green",
            box=box.HEAVY,
        )


class RenderTablaDispositivos:

    def render(self, targets: dict[str, Dispositivo]) -> Panel:
        tabla = Table(
            box=box.SIMPLE_HEAD,
            header_style="bold green",
            show_edge=False,
            expand=True,
        )
        tabla.add_column("MAC", style="dim green", min_width=17, no_wrap=True)
        tabla.add_column("SSID", style="green", min_width=14)
        tabla.add_column("Vendor", style="cyan", min_width=12)
        tabla.add_column("dBm", justify="right", min_width=5)
        tabla.add_column("Nivel", min_width=8)
        tabla.add_column("Rand", justify="center", min_width=4)
        tabla.add_column("Pkts", justify="right", min_width=4)

        activos = sorted(
            [d for d in targets.values() if d.activo],
            key=lambda d: d.rssi,
            reverse=True,
        )
        for dev in activos[:20]:
            nivel_txt = Text()
            nivel_txt.append(dev.nivel_amenaza, style=f"bold {dev.color_amenaza}")
            rand_txt = (
                Text("R", style="bold magenta")
                if dev.mac_aleatoria
                else Text("-", style="dim")
            )
            tabla.add_row(
                dev.mac,
                dev.ssid[:14],
                dev.vendor[:12],
                Text(str(dev.rssi), style=dev.color_amenaza),
                nivel_txt,
                rand_txt,
                str(dev.paquetes),
            )

        return Panel(
            tabla,
            title="[bold green]◈ DISPOSITIVOS[/bold green]",
            subtitle=f"[dim]activos: {len(activos)}[/dim]",
            border_style="green",
            box=box.HEAVY,
        )


class RenderTablaGeo:

    def render(self, geo_cache: dict[str, GeoIP]) -> Panel:
        tabla = Table(
            box=box.SIMPLE_HEAD,
            header_style="bold green",
            show_edge=False,
            expand=True,
        )
        tabla.add_column("IP", style="dim green", min_width=15, no_wrap=True)
        tabla.add_column("Ciudad", style="green", min_width=12)
        tabla.add_column("País", min_width=4)
        tabla.add_column("Org", style="dim", min_width=16)
        tabla.add_column("Tipo", min_width=8)

        for geo in sorted(geo_cache.values(), key=lambda g: g.ts, reverse=True)[:15]:
            color = RenderMapa.COLOR_TIPO.get(geo.tipo, "green")
            tipo_txt = Text()
            tipo_txt.append(geo.tipo.upper(), style=f"bold {color}")
            tabla.add_row(
                geo.ip,
                geo.ciudad[:12],
                geo.pais,
                (geo.org or geo.isp)[:16],
                tipo_txt,
            )

        return Panel(
            tabla,
            title="[bold green]◈ IPs GEOLOCALIZADAS[/bold green]",
            subtitle=f"[dim]total: {len(geo_cache)}[/dim]",
            border_style="green",
            box=box.HEAVY,
        )


class RenderLog:

    def __init__(self, max_lineas: int = MAX_LOG_LINES):
        self._lineas: deque[Text] = deque(maxlen=max_lineas)
        self._lock = threading.Lock()

    def agregar(self, msg: str, nivel: str = "INFO") -> None:
        color = {
            "INFO": "green",
            "WARN": "yellow",
            "DANGER": "red",
            "GEO": "cyan",
            "DEBUG": "dim",
        }.get(nivel, "white")
        ts = datetime.now(tz=UTC).strftime("%H:%M:%S")
        line = Text()
        line.append(ts, style="dim green")
        line.append(" ")
        line.append(f"[{nivel:<6}]", style=color)
        line.append(" ")
        line.append(msg, style="dim green" if nivel == "INFO" else color)
        with self._lock:
            self._lineas.append(line)

    def render(self) -> Panel:
        with self._lock:
            contenido = (
                Text("\n").join(self._lineas)
                if self._lineas
                else Text("[dim]Esperando eventos...[/dim]")
            )
        return Panel(
            contenido,
            title="[bold green]◈ EVENTOS  [dim](E → exportar sesión)[/dim][/bold green]",
            border_style="green",
            box=box.HEAVY,
        )


class RadarSentinel:
    def __init__(
        self,
        interface: str = "wlan0mon",
        demo_mode: bool = False,
        modo: str = "dual",
        beep: bool = False,
        mmdb_path: str | None = None,
    ) -> None:
        self.interface = interface
        self.demo_mode = demo_mode or not _SCAPY_OK
        self.modo = modo
        self.beep = beep

        self._targets: dict[str, Dispositivo] = {}
        self.targets = self._targets
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._export_flag = threading.Event()

        self._geo = GeoLocalizador(mmdb_path=mmdb_path)
        self._log = RenderLog()
        self._exportador = ExportadorSesion()

        self._r_radar = RenderRadar()
        self._r_mapa = RenderMapa()
        self._r_disp = RenderTablaDispositivos()
        self._r_geo = RenderTablaGeo()

        self._paquetes = 0

    @staticmethod
    def _es_mac_aleatoria(mac: str) -> bool:
        try:
            primer_octeto = int(mac.split(":")[0], 16)
            return bool(primer_octeto & 0x02)
        except (ValueError, IndexError):
            return False

    @staticmethod
    def _vendor(mac: str) -> str:
        prefix = mac.upper()[:8]
        return OUI.get(prefix, "Desconocido")

    def _registrar(self, mac: str, rssi: int, ssid: str) -> None:
        es_rand = self._es_mac_aleatoria(mac)
        with self._lock:
            if mac not in self._targets:
                dev = Dispositivo(
                    mac=mac,
                    ssid=ssid,
                    vendor=self._vendor(mac) if not es_rand else "MAC aleatorizada",
                    rssi=rssi,
                    mac_aleatoria=es_rand,
                )
                self._targets[mac] = dev
                nivel_log = "WARN" if rssi > -50 else "INFO"
                rand_tag = " [RAND]" if es_rand else ""
                self._log.agregar(
                    f"Nuevo: {mac}{rand_tag}  {ssid}  ({dev.vendor})",
                    nivel_log,
                )
                if self.beep and dev.nivel_amenaza == "CRITICO":
                    threading.Thread(target=_beep, args=(2,), daemon=True).start()
            else:
                self._targets[mac].rssi = rssi
                self._targets[mac].last_seen = time.time()
                self._targets[mac].paquetes += 1
                if ssid and ssid != "Oculto":
                    self._targets[mac].ssid = ssid
        self._paquetes += 1

    def _packet_callback(self, pkt) -> None:
        if not pkt.haslayer(Dot11):
            return
        mac = pkt.addr2
        if not mac or mac == "ff:ff:ff:ff:ff:ff":
            return
        try:
            rssi = int(pkt.dBm_AntSignal)
        except Exception:
            rssi = -90
        ssid = "Oculto"
        if pkt.haslayer(Dot11Elt) and pkt.info:
            with contextlib.suppress(Exception):
                ssid = pkt.info.decode("utf-8", errors="ignore") or "Oculto"
        self._registrar(mac, rssi, ssid)

        try:
            if ScapyIP and pkt.haslayer(ScapyIP):
                src_ip = pkt[ScapyIP].src
                if self._geo.es_publica(src_ip):
                    geo = self._geo.obtener(src_ip)
                    if geo:
                        nivel = "DANGER" if geo.tipo == "danger" else "GEO"
                        self._log.agregar(
                            f"IP: {src_ip} → {geo.ciudad}, {geo.pais}", nivel
                        )
                        # NUEVA: beep en IP peligrosa
                        if self.beep and geo.tipo == "danger":
                            threading.Thread(
                                target=_beep, args=(3,), daemon=True
                            ).start()
        except Exception:
            pass

    def _demo_worker(self) -> None:
        macs_demo = [
            ("AA:BB:CC:DD:EE:01", "8C:64:A2", "iPhone_de_Casa", -45),
            ("AA:BB:CC:DD:EE:02", "58:CB:52", "Galaxy_S24", -62),
            ("AA:BB:CC:DD:EE:03", "D8:24:BD", "Router_Huawei", -38),
            ("AA:BB:CC:DD:EE:04", "B8:27:EB", "RaspberryPi-AP", -71),
            ("AA:BB:CC:DD:EE:05", "64:16:7F", "IntelNUC", -55),
            ("AA:BB:CC:DD:EE:06", "FC:EC:DA", "Xiaomi_TV", -80),
            ("02:AB:CD:EF:01:23", "02:AB:CD", "iPhone_rand", -67),
        ]
        ips_demo = [
            "8.8.8.8",
            "1.1.1.1",
            "45.33.32.156",
            "104.21.14.9",
            "185.220.101.4",
            "23.185.0.1",
            "198.51.100.7",
        ]
        self._log.agregar("Modo DEMO activo — sin hardware real", "WARN")
        idx = 0
        while not self._stop.is_set():
            mac_completa, oui, ssid, base_rssi = macs_demo[idx % len(macs_demo)]
            rssi = base_rssi + random.randint(-5, 5)
            mac = f"{oui}:{mac_completa[-8:]}"
            self._registrar(mac, rssi, ssid)
            if idx % 3 == 0:
                ip = ips_demo[idx % len(ips_demo)]
                self._geo.obtener(ip)
            idx += 1
            time.sleep(0.8 + random.random())

    def _sniffer_worker(self) -> None:
        self._log.agregar(f"Sniffing en {self.interface}...", "INFO")
        try:
            scapy_sniff(
                iface=self.interface,
                prn=self._packet_callback,
                store=False,
                stop_filter=lambda _: self._stop.is_set(),
            )
        except Exception as e:
            self._log.agregar(f"Error sniffer: {e}", "DANGER")

    def _purge_worker(self) -> None:
        while not self._stop.is_set():
            time.sleep(10)
            with self._lock:
                antes = len(self._targets)
                self._targets = {m: d for m, d in self._targets.items() if d.activo}
                eliminados = antes - len(self._targets)
            if eliminados:
                self._log.agregar(
                    f"Purgados {eliminados} dispositivos inactivos", "DEBUG"
                )

    def _build_layout(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="main"),
            Layout(name="footer", size=MAX_LOG_LINES + 2),
        )

        if self.modo == "radar":
            layout["main"].split_row(
                Layout(name="radar", ratio=2),
                Layout(name="tabla_disp", ratio=3),
            )
        elif self.modo == "mapa":
            layout["main"].split_row(
                Layout(name="mapa", ratio=2),
                Layout(name="tabla_geo", ratio=3),
            )
        else:
            layout["main"].split_row(
                Layout(name="izquierda", ratio=2),
                Layout(name="derecha", ratio=3),
            )
            layout["izquierda"].split_column(
                Layout(name="radar"),
                Layout(name="tabla_disp"),
            )
            layout["derecha"].split_column(
                Layout(name="mapa"),
                Layout(name="tabla_geo"),
            )
        return layout

    def _render_header(self) -> Panel:
        ts = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        modo = (
            "[yellow]DEMO[/yellow]"
            if self.demo_mode
            else f"[green]{self.interface}[/green]"
        )
        with self._lock:
            n = len(self._targets)
        txt = Text()
        txt.append("APEX SENTINEL", style="bold green")
        txt.append(" · RadarSentinel v2.3 · ", style="dim green")
        txt.append(f"iface: {modo}", style="green")
        txt.append(f"  modo: [cyan]{self.modo}[/cyan]", style="")
        txt.append(f"  paquetes: {self._paquetes}", style="dim green")
        txt.append(f"  dispositivos: {n}", style="green")
        txt.append(f"  {ts}", style="dim")
        return Panel(txt, border_style="green", box=box.HEAVY)

    def _update_layout(
        self,
        layout: Layout,
        targets_snap: dict[str, Dispositivo],
        geo_snap: dict[str, GeoIP],
    ) -> None:
        layout["header"].update(self._render_header())
        layout["footer"].update(self._log.render())

        if self.modo == "radar":
            layout["radar"].update(self._r_radar.render(targets_snap))
            layout["tabla_disp"].update(self._r_disp.render(targets_snap))
        elif self.modo == "mapa":
            layout["mapa"].update(self._r_mapa.render(geo_snap))
            layout["tabla_geo"].update(self._r_geo.render(geo_snap))
        else:  # dual
            layout["radar"].update(self._r_radar.render(targets_snap))
            layout["tabla_disp"].update(self._r_disp.render(targets_snap))
            layout["mapa"].update(self._r_mapa.render(geo_snap))
            layout["tabla_geo"].update(self._r_geo.render(geo_snap))

    def _do_export(self) -> None:
        with self._lock:
            t_snap = dict(self._targets)
        g_snap = self._geo.cache
        try:
            jpath, cpath = self._exportador.exportar(t_snap, g_snap)
            self._log.agregar(f"Exportado → {jpath.name}  {cpath.name}", "INFO")

            sentinel = getattr(self, "sentinel", None)
            if sentinel:
                from core.evidence_hooks import firmar_archivos_radar

                firmar_archivos_radar(sentinel, jpath, cpath, len(t_snap), len(g_snap))

        except Exception as e:
            self._log.agregar(f"Error al exportar: {e}", "DANGER")

    def run(self) -> None:
        console = Console()
        layout = self._build_layout()

        if self.demo_mode:
            threading.Thread(target=self._demo_worker, daemon=True).start()
        else:
            threading.Thread(target=self._sniffer_worker, daemon=True).start()
        threading.Thread(target=self._purge_worker, daemon=True).start()

        try:
            with Live(layout, console=console, refresh_per_second=4, screen=True):
                while True:
                    self._r_radar.tick()
                    with self._lock:
                        targets_snap = dict(self._targets)
                    geo_snap = self._geo.cache

                    self._update_layout(layout, targets_snap, geo_snap)

                    if self._export_flag.is_set():
                        self._export_flag.clear()
                        threading.Thread(target=self._do_export, daemon=True).start()

                    time.sleep(0.25)

        except KeyboardInterrupt:
            self._stop.set()
            console.print("\n[bold green][ RadarSentinel detenido ][/bold green]")

    def render_radar(self) -> Panel:
        with self._lock:
            snap = dict(self._targets)
        self._r_radar.tick()
        return self._r_radar.render(snap)

    def render_mapa(self) -> Panel:
        return self._r_mapa.render(self._geo.cache)

    def get_targets(self) -> dict[str, Dispositivo]:
        with self._lock:
            return dict(self._targets)

    def get_geo_cache(self) -> dict[str, GeoIP]:
        return self._geo.cache

    def trigger_export(self) -> None:
        self._export_flag.set()


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="RadarSentinel — Radar Wi-Fi + Mapa GeoIP")
    p.add_argument("--iface", default="wlan0mon", help="Interfaz en modo monitor")
    p.add_argument("--demo", action="store_true", help="Modo demo (sin hardware)")
    p.add_argument(
        "--modo",
        choices=["radar", "mapa", "dual"],
        default="dual",
        help="Modo de visualización",
    )
    p.add_argument(
        "--beep", action="store_true", help="Alertas sonoras al detectar CRÍTICO/danger"
    )
    p.add_argument(
        "--mmdb",
        default=None,
        metavar="RUTA",
        help="Ruta al archivo GeoLite2-City.mmdb (geo local, sin red)",
    )
    return p.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    radar = RadarSentinel(
        interface=args.iface,
        demo_mode=args.demo,
        modo=args.modo,
        beep=args.beep,
        mmdb_path=args.mmdb,
    )
    radar.run()
