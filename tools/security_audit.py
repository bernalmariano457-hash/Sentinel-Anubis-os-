"""Auditoría de dependencias de Sentinel Anubis OS.

Corre `pip-audit` sobre las dependencias instaladas y falla si encuentra
una vulnerabilidad conocida que no esté explícitamente ignorada (y vigente)
en security/audit-ignores.txt. Pensado para usarse en CI y localmente antes
de instalar un extra nuevo.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_IGNORES = ROOT / "security" / "audit-ignores.txt"

_SKIP_EXTRAS = frozenset({"all", "uconsole", "termux", "kali", "dev"})


class AuditConfigError(Exception):
    """Configuración de la auditoría inválida (mensaje apto para mostrar)."""


@dataclass(frozen=True)
class Ignore:
    vuln_id: str
    expires: date
    reason: str


def parse_ignores(text: str) -> list[Ignore]:
    out: list[Ignore] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 3 or not all(parts):
            raise AuditConfigError(
                f"línea {n}: usa 'ID | AAAA-MM-DD | motivo' (los tres campos son obligatorios)"
            )
        try:
            expires = date.fromisoformat(parts[1])
        except ValueError as e:
            raise AuditConfigError(f"línea {n}: fecha inválida '{parts[1]}'") from e
        out.append(Ignore(parts[0], expires, parts[2]))
    return out


def split_ignores(
    ignores: list[Ignore], today: date
) -> tuple[list[Ignore], list[Ignore]]:
    vigentes = [i for i in ignores if i.expires >= today]
    return vigentes, [i for i in ignores if i.expires < today]


def audited_extras(pyproject: dict[str, Any]) -> list[str]:
    extras = pyproject.get("project", {}).get("optional-dependencies", {})
    return sorted(k for k in extras if k not in _SKIP_EXTRAS)


def pins_from_report(report: dict[str, Any]) -> list[str]:
    pins: set[str] = set()
    for item in report.get("install", []):
        meta = item.get("metadata") or {}
        name, version = meta.get("name"), meta.get("version")
        if name and version and name != "sentinel-anubis-os":
            pins.add(f"{name}=={version}")
    return sorted(pins, key=str.lower)


def resolve(project_dir: Path, extras: list[str]) -> list[str]:
    spec = f"{project_dir}[{','.join(extras)}]" if extras else str(project_dir)
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--dry-run",
                "--ignore-installed",
                "--quiet",
                "--report",
                str(report),
                spec,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not report.exists():
            raise AuditConfigError(
                "no se pudieron resolver las dependencias:\n"
                + proc.stderr.strip()[-1500:]
            )
        return pins_from_report(json.loads(report.read_text(encoding="utf-8")))


def run_pip_audit(pins: list[str], ignore_ids: list[str]) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        req.write_text("\n".join(pins) + "\n", encoding="utf-8")
        cmd = [
            sys.executable,
            "-m",
            "pip_audit",
            "-r",
            str(req),
            "--no-deps",
            "--disable-pip",
            "--progress-spinner",
            "off",
            "--desc",
            "off",
        ]
        for vid in ignore_ids:
            cmd += ["--ignore-vuln", vid]
        return subprocess.run(cmd, check=False).returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pyproject", type=Path, default=ROOT / "pyproject.toml")
    ap.add_argument("--ignores", type=Path, default=DEFAULT_IGNORES)
    args = ap.parse_args(argv)

    try:
        data = tomllib.loads(args.pyproject.read_text(encoding="utf-8"))
        ignores = parse_ignores(
            args.ignores.read_text(encoding="utf-8") if args.ignores.exists() else ""
        )
        vigentes, caducadas = split_ignores(ignores, date.today())
        if caducadas:
            for i in caducadas:
                print(
                    f"EXCEPCIÓN CADUCADA: {i.vuln_id} (venció {i.expires}): {i.reason}",
                    file=sys.stderr,
                )
            print(
                "Revisa cada una: actualiza la dependencia o renueva la fecha con motivo.",
                file=sys.stderr,
            )
            return 2
        extras = audited_extras(data)
        pins = resolve(args.pyproject.parent, extras)
    except (AuditConfigError, OSError, tomllib.TOMLDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    print(f"Auditando {len(pins)} paquetes (base + extras: {', '.join(extras)})")
    for i in vigentes:
        print(f"  excepción vigente hasta {i.expires}: {i.vuln_id} — {i.reason}")
    return run_pip_audit(pins, [i.vuln_id for i in vigentes])


if __name__ == "__main__":
    raise SystemExit(main())
