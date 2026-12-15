"""Lógica pura de tools/security_audit.py (la red y pip se prueban en el CI)."""

from __future__ import annotations

import tomllib
from datetime import date
from pathlib import Path

import pytest

from tools import security_audit as sa

HOY = date(2026, 12, 7)


def test_parse_ignores_lee_y_salta_comentarios() -> None:
    texto = "# nota\n\nPYSEC-1 | 2027-03-07 | sin parche aún\n  CVE-2 | 2026-12-07 | otro  \n"
    ign = sa.parse_ignores(texto)
    assert [(i.vuln_id, i.expires, i.reason) for i in ign] == [
        ("PYSEC-1", date(2027, 3, 7), "sin parche aún"),
        ("CVE-2", date(2026, 12, 7), "otro"),
    ]


@pytest.mark.parametrize(
    "linea",
    [
        "PYSEC-1",
        "PYSEC-1 | 2027-03-07",
        "PYSEC-1 | 2027-03-07 |",
        "PYSEC-1 |  | motivo",
        "PYSEC-1 | mañana | motivo",
        "PYSEC-1 | 2027-13-45 | motivo",
    ],
)
def test_ignore_incompleto_o_con_fecha_mala_se_rechaza(linea: str) -> None:
    with pytest.raises(sa.AuditConfigError):
        sa.parse_ignores(linea)


def test_caducidad() -> None:
    ign = sa.parse_ignores(
        "A | 2026-12-06 | ayer\nB | 2026-12-07 | hoy\nC | 2027-01-01 | luego"
    )
    vigentes, caducadas = sa.split_ignores(ign, HOY)
    assert [i.vuln_id for i in vigentes] == ["B", "C"]
    assert [i.vuln_id for i in caducadas] == ["A"]


def test_extras_auditados_excluyen_alias_y_dev() -> None:
    data = {
        "project": {
            "optional-dependencies": {
                "network": [],
                "rtlsdr": [],
                "dev": [],
                "all": [],
                "kali": [],
                "uconsole": [],
                "termux": [],
            }
        }
    }
    assert sa.audited_extras(data) == ["network", "rtlsdr"]


def test_pins_del_reporte_sin_duplicados_ni_el_propio_proyecto() -> None:
    reporte = {
        "install": [
            {"metadata": {"name": "Pillow", "version": "13.0.0"}},
            {"metadata": {"name": "bcrypt", "version": "4.3.0"}},
            {"metadata": {"name": "Pillow", "version": "13.0.0"}},
            {"metadata": {"name": "sentinel-anubis-os", "version": "2.4.0"}},
            {},
        ]
    }
    assert sa.pins_from_report(reporte) == ["bcrypt==4.3.0", "Pillow==13.0.0"]


def test_el_archivo_de_excepciones_del_repo_es_valido() -> None:
    texto = sa.DEFAULT_IGNORES.read_text(encoding="utf-8")
    ign = sa.parse_ignores(texto)
    assert all(i.reason and i.expires for i in ign)


def test_los_extras_del_repo_se_pueden_leer() -> None:
    data = tomllib.loads((Path(sa.ROOT) / "pyproject.toml").read_text(encoding="utf-8"))
    extras = sa.audited_extras(data)
    assert "network" in extras and "dev" not in extras


def test_excepcion_caducada_hace_fallar_la_auditoria(tmp_path: Path, capsys) -> None:
    ign = tmp_path / "ign.txt"
    ign.write_text("PYSEC-1 | 2000-01-01 | vieja\n", encoding="utf-8")
    codigo = sa.main(["--ignores", str(ign)])
    assert codigo == 2
    assert "CADUCADA" in capsys.readouterr().err


def test_archivo_de_excepciones_mal_formado_falla(tmp_path: Path, capsys) -> None:
    ign = tmp_path / "ign.txt"
    ign.write_text("sin-formato\n", encoding="utf-8")
    assert sa.main(["--ignores", str(ign)]) == 2
    assert "error" in capsys.readouterr().err
