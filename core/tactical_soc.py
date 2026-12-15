from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import tempfile
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.evidence_bridge import register_evidence
from core.kernel_firewall import FirewallError, KernelFirewall, normalizar_ip

logger = logging.getLogger("apex_sentinel_soc")


class IngestaSuricata:
    """Sigue ``eve.json`` como un ``tail -F``.

    * Por defecto arranca al FINAL del archivo: no reprocesa (ni bloquea)
      alertas viejas del historial. ``desde_inicio=True`` lo relee entero.
    * Solo entrega líneas completas: si Suricata está a mitad de escribir
      una alerta, espera al resto en vez de perderla.
    * Detecta rotación (archivo nuevo o más pequeño) y reinicia el offset.
    """

    _CHUNK = 1 << 20  # 1 MiB por lectura

    def __init__(
        self,
        ruta_eve_json: str | Path,
        poll_interval: float = 1.0,
        desde_inicio: bool = False,
    ) -> None:
        self._ruta = Path(ruta_eve_json)
        self._poll_interval = poll_interval
        self._offset: int | None = 0 if desde_inicio else None
        self._inode: int | None = None
        self._avisado_faltante = False

    async def eventos(self) -> AsyncIterator[dict[str, Any]]:
        while True:
            try:
                st = self._ruta.stat()
                self._avisado_faltante = False
                if self._offset is None:
                    self._offset = st.st_size  # solo lo que llegue desde ahora
                elif self._inode is not None and (
                    st.st_ino != self._inode or st.st_size < self._offset
                ):
                    logger.info(
                        "Rotación detectada en %s; leyendo desde el inicio.", self._ruta
                    )
                    self._offset = 0
                self._inode = st.st_ino

                while st.st_size > self._offset:
                    with self._ruta.open("rb") as fh:
                        fh.seek(self._offset)
                        datos = fh.read(self._CHUNK)
                    fin = datos.rfind(b"\n")
                    if fin == -1:
                        if len(datos) >= self._CHUNK:  # línea absurdamente larga
                            logger.warning("Línea > %d bytes descartada.", self._CHUNK)
                            self._offset += len(datos)
                            continue
                        break  # línea incompleta: esperar
                    bloque = datos[: fin + 1]
                    self._offset += len(bloque)
                    for linea in bloque.splitlines():
                        linea = linea.strip()
                        if not linea:
                            continue
                        try:
                            yield json.loads(linea)
                        except json.JSONDecodeError:
                            logger.debug("Línea JSON inválida ignorada.")
            except FileNotFoundError:
                if self._offset is None:
                    self._offset = 0  # si aparece después, leerlo completo
                if not self._avisado_faltante:
                    logger.warning(
                        "No existe %s: esperando a que Suricata lo cree.", self._ruta
                    )
                    self._avisado_faltante = True
            except OSError as exc:
                logger.warning("Error leyendo %s: %s", self._ruta, exc)
            await asyncio.sleep(self._poll_interval)


class FeedSimulado:
    def __init__(
        self, eventos_simulados: list[dict[str, Any]], intervalo: float = 3.0
    ) -> None:
        self._eventos = eventos_simulados
        self._intervalo = intervalo

    async def eventos(self) -> AsyncIterator[dict[str, Any]]:
        for evento in self._eventos:
            await asyncio.sleep(self._intervalo)
            yield evento


@dataclass
class ReglaRespuesta:
    severidad_minima: int = 1
    cooldown_seg: float = 30.0
    ips_protegidas: frozenset[str] = field(default_factory=frozenset)
    dry_run: bool = True


class TacticalSOC:
    _MAX_HISTORIAL = 4096

    def __init__(
        self,
        ingesta: IngestaSuricata | FeedSimulado,
        playbook: ResponsePlaybook,
        regla: ReglaRespuesta,
        on_alerta: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._ingesta = ingesta
        self._playbook = playbook
        self._regla = regla
        self._on_alerta = on_alerta
        self._ultimo_bloqueo: dict[str, float] = {}
        # Se comparan en forma canónica (IPv6 largo, ::ffff:a.b.c.d, etc.).
        self._protegidas = frozenset(
            n for n in map(normalizar_ip, regla.ips_protegidas) if n
        )
        self.estadisticas: dict[str, int] = {
            "alertas": 0,
            "bajo_umbral": 0,
            "ip_invalida": 0,
            "protegidas": 0,
            "cooldown": 0,
            "respondidas": 0,
            "errores": 0,
        }

    async def ejecutar(self) -> None:
        async for evento in self._ingesta.eventos():
            if not isinstance(evento, dict) or evento.get("event_type") != "alert":
                continue
            try:
                await self._procesar_alerta(evento)
            except asyncio.CancelledError:
                raise
            except Exception:
                # Un evento raro no puede tumbar el SOC entero.
                self.estadisticas["errores"] += 1
                logger.exception("Error procesando una alerta; el SOC sigue activo.")

    async def _procesar_alerta(self, evento: dict[str, Any]) -> None:
        self.estadisticas["alertas"] += 1
        alerta = evento.get("alert")
        if not isinstance(alerta, dict):
            alerta = {}
        try:
            severidad = int(alerta.get("severity", 3))
        except (TypeError, ValueError):
            severidad = 3

        if self._on_alerta is not None:
            try:
                self._on_alerta(evento)
            except Exception:
                # Si falla la pantalla, la respuesta debe ejecutarse igual.
                logger.exception("Falló el aviso visual de la alerta.")

        if severidad > self._regla.severidad_minima:
            self.estadisticas["bajo_umbral"] += 1
            return
        ip_origen = normalizar_ip(evento.get("src_ip"))
        if ip_origen is None:
            self.estadisticas["ip_invalida"] += 1
            return
        if ip_origen in self._protegidas:
            self.estadisticas["protegidas"] += 1
            return

        ahora = time.monotonic()
        ultimo = self._ultimo_bloqueo.get(ip_origen)
        if ultimo is not None and ahora - ultimo < self._regla.cooldown_seg:
            self.estadisticas["cooldown"] += 1
            return
        self._ultimo_bloqueo[ip_origen] = ahora
        self._podar_historial(ahora)

        self.estadisticas["respondidas"] += 1
        await self._playbook.responder(evento, ip_origen, dry_run=self._regla.dry_run)

    def _podar_historial(self, ahora: float) -> None:
        if len(self._ultimo_bloqueo) <= self._MAX_HISTORIAL:
            return
        limite = ahora - max(self._regla.cooldown_seg * 10, 3600.0)
        self._ultimo_bloqueo = {
            ip: t for ip, t in self._ultimo_bloqueo.items() if t >= limite
        }

    @staticmethod
    def _ip_valida(valor: str) -> bool:
        return normalizar_ip(valor) is not None


class ResponsePlaybook:
    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        workspace: Path,
        operator_id: str,
        firewall: KernelFirewall | None = None,
    ) -> None:
        self._loop = loop
        self._workspace = workspace
        self._operator_id = operator_id
        self._firewall = firewall

    async def responder(
        self, evento: dict[str, Any], ip_origen: str, dry_run: bool
    ) -> None:
        firma = evento.get("alert", {}).get("signature", "?")
        logger.critical("ALERTA CRÍTICA de %s — %s", ip_origen, firma)

        bloqueo: dict[str, Any] | None = None
        bloqueada = False
        if dry_run:
            logger.info("[dry-run] Se habría bloqueado %s en el firewall.", ip_origen)
        elif self._firewall is not None:
            # Anti-flapping en el kernel: set de nftables con caducidad,
            # bloqueo idempotente y duración creciente en reincidentes.
            try:
                res = await self._loop.run_in_executor(
                    None, self._firewall.bloquear, ip_origen
                )
                bloqueo = res.como_dict()
                bloqueada = True
                if res.accion == "ya_bloqueada":
                    logger.info(
                        "IP %s ya estaba bloqueada en el kernel; " "sin cambios.",
                        ip_origen,
                    )
            except FirewallError as e:
                logger.error("No se pudo bloquear %s: %s", ip_origen, e)
        else:
            bloqueada = await self._loop.run_in_executor(
                None, self._bloquear_iptables, ip_origen
            )

        snapshot = await self._loop.run_in_executor(None, self._tomar_snapshot)
        paquete = {
            "evento_suricata": evento,
            "snapshot_sistema": snapshot,
            "ip_bloqueada": ip_origen if bloqueada else None,
            "bloqueo": bloqueo,
        }

        def _guardar_y_firmar():
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8"
            ) as f:
                json.dump(paquete, f, indent=2)
                temp_path = Path(f.name)

            register_evidence(
                workspace=self._workspace,
                operator_id=self._operator_id,
                artifact_path=temp_path,
                artifact_type="soc_alerta",
                details={"ip": ip_origen, "firma": firma},
            )

        try:
            await self._loop.run_in_executor(None, _guardar_y_firmar)
        except Exception:
            logger.exception(
                "Fallo al sellar la evidencia de la alerta de %s", ip_origen
            )

    @staticmethod
    def _bloquear_iptables(ip_origen: str) -> bool:
        """Respaldo si nftables no está disponible (sin caducidad)."""
        try:
            existe = (
                subprocess.run(
                    ["sudo", "iptables", "-C", "INPUT", "-s", ip_origen, "-j", "DROP"],
                    capture_output=True,
                    check=False,
                ).returncode
                == 0
            )
            if existe:
                logger.info("IP %s ya estaba bloqueada en iptables.", ip_origen)
                return True
            subprocess.run(
                ["sudo", "iptables", "-A", "INPUT", "-s", ip_origen, "-j", "DROP"],
                check=True,
                capture_output=True,
            )
            logger.info("IP %s bloqueada vía iptables.", ip_origen)
            return True
        except Exception as e:
            logger.error("No se pudo bloquear %s: %s", ip_origen, e)
            return False

    @staticmethod
    def _tomar_snapshot() -> dict[str, Any]:
        snapshot: dict[str, Any] = {"timestamp": time.time()}
        comandos = {
            "procesos": ["tasklist"] if subprocess.os.name == "nt" else ["ps", "aux"]
        }
        for clave, comando in comandos.items():
            try:
                resultado = subprocess.run(
                    comando, capture_output=True, text=True, timeout=5, check=False
                )
                snapshot[clave] = resultado.stdout
            except Exception as exc:
                snapshot[clave] = f"<no disponible: {exc}>"
        return snapshot
