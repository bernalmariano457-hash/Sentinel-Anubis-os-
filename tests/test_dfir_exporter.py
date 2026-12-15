from __future__ import annotations

import json
from datetime import UTC, datetime, timezone

import pytest

from core.dfir_exporter import (
    DfirExportError,
    TimelineEvent,
    TimelineValidationError,
    TimesketchExporter,
    evento_a_timesketch,
)


def _evento(**overrides) -> TimelineEvent:
    base = dict(
        event_id="a3e1c2d4-0000-0000-0000-000000000001",
        timestamp=datetime(2026, 12, 13, 10, 30, 0, tzinfo=UTC),
        source="wifi",
        type="deauth_detectado",
        artifact_ref="captures/sesion42.pcap",
        artifact_hash="a" * 64,
        description="Deautenticación masiva detectada en BSSID AA:BB:CC:DD:EE:FF",
    )
    base.update(overrides)
    return TimelineEvent(**base)


class TestConversionBasica:
    def test_campos_obligatorios_de_timesketch(self):
        evt = evento_a_timesketch(_evento())
        assert (
            evt.message == "Deautenticación masiva detectada en BSSID AA:BB:CC:DD:EE:FF"
        )
        assert evt.datetime == "2026-12-13T10:30:00+00:00"
        assert evt.timestamp_desc == "Wi-Fi capture time"
        assert evt.timestamp == int(
            datetime(2026, 12, 13, 10, 30, 0, tzinfo=UTC).timestamp() * 1_000_000
        )

    def test_campos_extra_viajan_en_el_evento(self):
        evt = evento_a_timesketch(_evento())
        assert evt.extra["event_id"] == "a3e1c2d4-0000-0000-0000-000000000001"
        assert evt.extra["artifact_hash"] == "a" * 64

    def test_to_json_line_es_json_valido_con_los_campos_mandatorios(self):
        evt = evento_a_timesketch(_evento())
        linea = json.loads(evt.to_json_line())
        assert {"message", "datetime", "timestamp_desc", "timestamp"} <= linea.keys()

    def test_zona_horaria_distinta_se_normaliza_a_utc(self):
        from datetime import timedelta

        tz_local = timezone(timedelta(hours=-5))
        evt = evento_a_timesketch(
            _evento(timestamp=datetime(2026, 12, 13, 5, 30, 0, tzinfo=tz_local))
        )
        assert evt.datetime == "2026-12-13T10:30:00+00:00"


class TestValidacion:
    def test_description_vacia_lanza_error(self):
        with pytest.raises(TimelineValidationError):
            evento_a_timesketch(_evento(description=""))

    def test_timestamp_sin_tzinfo_lanza_error(self):
        with pytest.raises(TimelineValidationError):
            evento_a_timesketch(_evento(timestamp=datetime(2026, 12, 13, 10, 30, 0)))

    def test_source_desconocida_lanza_error(self):
        with pytest.raises(TimelineValidationError):
            evento_a_timesketch(_evento(source="satelite"))

    def test_desde_esquema_con_campo_faltante_lanza_error(self):
        datos = {
            "event_id": "x",
            "timestamp": "2026-12-13T10:30:00+00:00",
            "source": "wifi",
            # falta "type"
            "artifact_ref": "x",
            "artifact_hash": "a" * 64,
            "description": "x",
        }
        with pytest.raises(TimelineValidationError):
            TimelineEvent.desde_esquema(datos)

    def test_desde_esquema_con_timestamp_invalido_lanza_error(self):
        datos = {
            "event_id": "x",
            "timestamp": "no-es-una-fecha",
            "source": "wifi",
            "type": "x",
            "artifact_ref": "x",
            "artifact_hash": "a" * 64,
            "description": "x",
        }
        with pytest.raises(TimelineValidationError):
            TimelineEvent.desde_esquema(datos)

    def test_desde_esquema_construye_bien_un_evento_valido(self):
        datos = {
            "schema_version": "1.0",
            "event_id": "x",
            "timestamp": "2026-12-13T10:30:00Z",
            "source": "wifi",
            "type": "x",
            "artifact_ref": "x",
            "artifact_hash": "a" * 64,
            "description": "x",
        }
        evt = TimelineEvent.desde_esquema(datos)
        assert evt.timestamp == datetime(2026, 12, 13, 10, 30, 0, tzinfo=UTC)


class TestExportadorEnLote:
    def test_exportar_omite_invalidos_y_sigue_con_el_resto(self, caplog):
        eventos = [_evento(), _evento(description=""), _evento(event_id="otro-id")]
        resultado = TimesketchExporter().exportar(eventos)
        assert len(resultado) == 2
        assert "no se pudo exportar" in caplog.text.lower()

    def test_exportar_a_jsonl_escribe_una_linea_por_evento(self, tmp_path):
        eventos = [_evento(), _evento(event_id="otro-id")]
        destino = tmp_path / "timeline.jsonl"
        n = TimesketchExporter().exportar_a_jsonl(eventos, destino)
        assert n == 2
        lineas = destino.read_text(encoding="utf-8").strip().splitlines()
        assert len(lineas) == 2
        for linea in lineas:
            obj = json.loads(linea)
            assert "message" in obj and "datetime" in obj and "timestamp_desc" in obj

    def test_exportar_a_jsonl_con_ruta_invalida_lanza_dfirexporterror(self):
        eventos = [_evento()]
        with pytest.raises(DfirExportError):
            TimesketchExporter().exportar_a_jsonl(
                eventos, "/ruta/que/no/existe/x.jsonl"
            )
