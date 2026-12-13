from __future__ import annotations

from modules.forense.Stealth import _ARCHIVOS_SENSIBLES

_DEBEN_ESTAR = {
    "core/data/security/.credentials",
    "core/data/logs/historial.json",
    "core/data/logs/events.jsonl",
    "core/data/logs/sentinel.log",
    "core/data/logs/audit.log",
}

_NO_DEBEN_ESTAR = {
    "capturas.pcap",
    "capturas_anubis.txt",
}


def test_archivos_sensibles_incluye_los_artefactos_conocidos():
    faltantes = _DEBEN_ESTAR - set(_ARCHIVOS_SENSIBLES)
    assert not faltantes, f"Faltan en _ARCHIVOS_SENSIBLES: {faltantes}"


def test_archivos_sensibles_sin_rutas_muertas():
    presentes = _NO_DEBEN_ESTAR & set(_ARCHIVOS_SENSIBLES)
    assert not presentes, f"Rutas muertas de vuelta en _ARCHIVOS_SENSIBLES: {presentes}"


def test_archivos_sensibles_sin_duplicados():
    assert len(_ARCHIVOS_SENSIBLES) == len(set(_ARCHIVOS_SENSIBLES))
