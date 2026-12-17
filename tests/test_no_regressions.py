from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import tools.no_regressions as nr


@pytest.fixture()
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True)
    monkeypatch.setattr(nr, "ROOT", tmp_path)
    return tmp_path


def _rastrear(repo: Path, nombre: str, contenido: str = "x = 1\n") -> Path:
    ruta = repo / nombre
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido, encoding="utf-8")
    subprocess.run(["git", "add", nombre], cwd=repo, check=True)
    return ruta


def test_repo_limpio_no_reporta_nada(repo: Path, capsys: pytest.CaptureFixture) -> None:
    _rastrear(repo, "core/algo_normal.py", "def f(): pass\n")
    assert nr.main() == 0
    assert "sin coincidencias" in capsys.readouterr().out


def test_archivo_prohibido_presente_falla(
    repo: Path, capsys: pytest.CaptureFixture
) -> None:
    _rastrear(repo, "core/esp32_bridge.py", "class ESP32Jammer: pass\n")
    assert nr.main() == 1
    err = capsys.readouterr().err
    assert "core/esp32_bridge.py" in err
    assert "jammer" in err.lower()


def test_no_hace_falta_que_este_rastreado_por_git(repo: Path) -> None:

    (repo / "get-pip.py").write_text("x", encoding="utf-8")
    assert nr.main() == 1


@pytest.mark.parametrize("patron", list(nr.CONTENIDO_PROHIBIDO))
def test_cada_patron_de_contenido_prohibido_se_detecta(
    repo: Path, patron: str, capsys: pytest.CaptureFixture
) -> None:
    _rastrear(repo, "core/algo.py", f"# ...\n{patron}\n# ...\n")
    assert nr.main() == 1
    err = capsys.readouterr().err
    assert "core/algo.py" in err
    assert patron in err


def test_varias_violaciones_se_reportan_todas(
    repo: Path, capsys: pytest.CaptureFixture
) -> None:
    _rastrear(repo, "core/esp32_bridge.py")
    _rastrear(repo, "core/bt_raro.py", 'def jam_start(self):\n    pass\n"btjam":\n')
    nr.main()
    err = capsys.readouterr().err
    assert "core/esp32_bridge.py" in err
    assert "core/bt_raro.py" in err
    assert err.count("core/bt_raro.py") >= 2


def test_el_propio_guardia_no_se_autodetecta(repo: Path) -> None:
    _rastrear(
        repo, "tools/no_regressions.py", Path(nr.__file__).read_text(encoding="utf-8")
    )
    assert nr.main() == 0


def test_archivo_binario_no_rompe_el_escaneo(repo: Path) -> None:
    ruta = repo / "core" / "algo.bin"
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_bytes(b"\xff\xfe\x00\x01sin texto valido utf-8 \x80\x81")
    subprocess.run(["git", "add", "core/algo.bin"], cwd=repo, check=True)
    assert nr.main() == 0  # no revienta, y el binario no contiene los patrones


def test_archivo_no_rastreado_por_git_no_se_escanea_por_contenido(repo: Path) -> None:
    ruta = repo / "core" / "sin_rastrear.py"
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text("class ESP32Jammer: pass\n", encoding="utf-8")
    assert nr.main() == 0


def test_main_real_contra_el_repo_del_proyecto() -> None:

    assert nr.main() == 0
