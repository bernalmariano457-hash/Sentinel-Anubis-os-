from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("apex_sentinel_dfir")


class DfirExportError(Exception):
    """Error base del exportador DFIR."""


class TimelineValidationError(DfirExportError):
    """Un TimelineEvent no tiene los datos mínimos para exportarse a
    Timesketch (p.ej. sin `description`, o con un timestamp sin zona
    horaria)."""


_FUENTES_VALIDAS = frozenset({"rf", "wifi", "ble", "system", "manual"})

_DESCRIPCION_POR_FUENTE: dict[str, str] = {
    "rf": "RF capture time",
    "wifi": "Wi-Fi capture time",
    "ble": "BLE capture time",
    "system": "System event time",
    "manual": "Manually recorded time",
}


@dataclass(frozen=True)
class TimelineEvent:

    event_id: str
    timestamp: datetime
    source: str
    type: str
    artifact_ref: str
    artifact_hash: str
    description: str
    time_uncertainty_ms: int = 0
    location: dict[str, float] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    correlation_id: str | None = None

    @classmethod
    def desde_esquema(cls, datos: dict[str, Any]) -> TimelineEvent:

        try:
            marca = datos["timestamp"]
            ts = (
                datetime.fromisoformat(marca.replace("Z", "+00:00"))
                if isinstance(marca, str)
                else marca
            )
            return cls(
                event_id=datos["event_id"],
                timestamp=ts,
                source=datos["source"],
                type=datos["type"],
                artifact_ref=datos["artifact_ref"],
                artifact_hash=datos["artifact_hash"],
                description=datos["description"],
                time_uncertainty_ms=datos.get("time_uncertainty_ms", 0),
                location=datos.get("location"),
                metadata=datos.get("metadata") or {},
                correlation_id=datos.get("correlation_id"),
            )
        except KeyError as exc:
            raise TimelineValidationError(
                f"Falta el campo obligatorio {exc} en el evento de timeline."
            ) from exc
        except ValueError as exc:
            raise TimelineValidationError(
                f"`timestamp` no es un ISO 8601 válido: {marca!r}."
            ) from exc


# ───────────────────────── Modelo de salida ────────────────────────────


@dataclass(frozen=True)
class TimesketchEvent:

    message: str
    datetime: str
    timestamp_desc: str
    timestamp: int
    extra: dict[str, Any] = field(default_factory=dict)

    def to_json_line(self) -> str:
        cuerpo = {
            "message": self.message,
            "datetime": self.datetime,
            "timestamp_desc": self.timestamp_desc,
            "timestamp": self.timestamp,
            **self.extra,
        }
        return json.dumps(cuerpo, ensure_ascii=False)


def _a_iso8601_utc(momento: datetime) -> str:
    if momento.tzinfo is None:
        raise TimelineValidationError(
            "El timestamp del evento no tiene zona horaria (naive datetime); "
            "AnubisOS siempre debe producir timestamps con tzinfo explícito "
            "(usa datetime.now(UTC), no datetime.now())."
        )
    return momento.astimezone(UTC).isoformat()


def _a_microsegundos_epoch(momento: datetime) -> int:
    return int(momento.astimezone(UTC).timestamp() * 1_000_000)


def evento_a_timesketch(evento: TimelineEvent) -> TimesketchEvent:

    if not evento.description or not evento.description.strip():
        raise TimelineValidationError(
            f"El evento {evento.event_id} no tiene `description`; "
            "Timesketch necesita un `message` no vacío."
        )
    if evento.source not in _FUENTES_VALIDAS:
        raise TimelineValidationError(
            f"El evento {evento.event_id} tiene `source` desconocido: "
            f"'{evento.source}' (válidos: {sorted(_FUENTES_VALIDAS)})."
        )

    extra: dict[str, Any] = {
        "event_id": evento.event_id,
        "source": evento.source,
        "type": evento.type,
        "artifact_ref": evento.artifact_ref,
        "artifact_hash": evento.artifact_hash,
        "time_uncertainty_ms": evento.time_uncertainty_ms,
    }
    if evento.correlation_id is not None:
        extra["correlation_id"] = evento.correlation_id
    if evento.location is not None:
        extra["location"] = evento.location
    if evento.metadata:
        extra["metadata"] = evento.metadata

    return TimesketchEvent(
        message=evento.description,
        datetime=_a_iso8601_utc(evento.timestamp),
        timestamp_desc=_DESCRIPCION_POR_FUENTE.get(evento.source, evento.source),
        timestamp=_a_microsegundos_epoch(evento.timestamp),
        extra=extra,
    )


class TimesketchExporter:

    def exportar(self, eventos: Iterable[TimelineEvent]) -> list[TimesketchEvent]:
        exportados: list[TimesketchEvent] = []
        errores = 0
        for evento in eventos:
            try:
                exportados.append(evento_a_timesketch(evento))
            except TimelineValidationError as exc:
                errores += 1
                logger.error("No se pudo exportar un evento a Timesketch: %s", exc)
        if errores:
            logger.warning(
                "%d evento(s) de %d no se pudieron exportar a Timesketch.",
                errores,
                errores + len(exportados),
            )
        return exportados

    def exportar_a_jsonl(
        self, eventos: Iterable[TimelineEvent], ruta: str | Path
    ) -> int:

        destino = Path(ruta)
        exportados = self.exportar(eventos)
        try:
            with destino.open("w", encoding="utf-8") as fh:
                for evt in exportados:
                    fh.write(evt.to_json_line())
                    fh.write("\n")
        except OSError as exc:
            raise DfirExportError(
                f"No se pudo escribir el archivo JSONL de Timesketch: {destino}"
            ) from exc
        logger.info(
            "Exportados %d eventos a %s (formato Timesketch JSONL).",
            len(exportados),
            destino,
        )
        return len(exportados)
