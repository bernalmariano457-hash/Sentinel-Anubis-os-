from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ARCHIVOS_PROHIBIDOS: dict[str, str] = {
    "get-pip.py": "binario de pip (2+ MB) que no debe versionarse",
    "core/esp32_bridge.py": "jammer de RF por ESP32",
    "tests/test_esp32.py": "arnés de prueba del jammer de RF",
    "core/test_tactical_soc.py": "duplicado accidental de tests/test_tactical_soc.py",
}

CONTENIDO_PROHIBIDO: dict[str, str] = {
    "ESP32Jammer": "jammer de RF por ESP32",
    "def jam_start": "flooding/jamming de Bluetooth",
    "def jam_stop": "flooding/jamming de Bluetooth",
    "def _btjam": "comando de jamming de Bluetooth en Main.py",
    "def _rfjam": "comando de jamming de RF en Main.py",
    '"btjam":': "registro del comando de jamming de Bluetooth",
    '"rfjam":': "registro del comando de jamming de RF",
}


def _archivos_rastreados_por_git() -> list[Path]:
    resultado = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [ROOT / linea for linea in resultado.stdout.splitlines() if linea]


def main() -> int:
    errores: list[str] = []

    for ruta_relativa, motivo in ARCHIVOS_PROHIBIDOS.items():
        if (ROOT / ruta_relativa).exists():
            errores.append(f"archivo prohibido presente: {ruta_relativa} ({motivo})")

    for archivo in _archivos_rastreados_por_git():
        if archivo.name in {"no_regressions.py", "test_no_regressions.py"}:
            continue
        if not archivo.is_file():
            continue
        try:
            texto = archivo.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for patron, motivo in CONTENIDO_PROHIBIDO.items():
            if patron in texto:
                ruta_rel = archivo.relative_to(ROOT)
                errores.append(f"{ruta_rel}: contiene '{patron}' ({motivo})")

    if errores:
        print("no_regressions.py: contenido prohibido detectado\n", file=sys.stderr)
        for e in errores:
            print(f"  - {e}", file=sys.stderr)
        print(
            "\nEsto ya se eliminó antes de forma deliberada. Si esta copia "
            "local lo tiene de vuelta, probablemente no se hizo `git pull` "
            "antes de comitear desde aquí.",
            file=sys.stderr,
        )
        return 1

    print("no_regressions.py: sin coincidencias.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
