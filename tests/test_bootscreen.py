from __future__ import annotations

from rich.console import Console

from core.bootscreen import (
    ANUBIS_ART,
    MODULOS_BOOT,
    MonitorTelemetria,
    SnapshotSistema,
    _cuadro_boot,
    _estado_grupos,
    _GRUPOS_MODULOS,
    mostrar_banner,
    mostrar_bootloader,
)
from core.ModuleRegistry import MODULOS


def _nombres_reales() -> set[str]:
    return {m.display_name for m in MODULOS}


_NUCLEO_NO_REGISTRADO = {"SOCManager",
                         "TacticalSOC", "AsyncRuntime", "ForensicBridge"}


class TestConsistenciaNombresModulos:

    def test_grupos_modulos_solo_referencia_nombres_conocidos(self) -> None:
        conocidos = _nombres_reales() | _NUCLEO_NO_REGISTRADO
        for grupo, nombres in _GRUPOS_MODULOS.items():
            desconocidos = set(nombres) - conocidos
            assert not desconocidos, (
                f"grupo {grupo!r} referencia nombres que no existen en "
                f"ModuleRegistry ni en el núcleo: {desconocidos}"
            )

    def test_modulos_boot_solo_referencia_nombres_conocidos(self) -> None:
        conocidos = _nombres_reales() | _NUCLEO_NO_REGISTRADO
        nombres = {m for m, _ in MODULOS_BOOT}
        desconocidos = nombres - conocidos
        assert not desconocidos, (
            f"MODULOS_BOOT referencia nombres que no existen en "
            f"ModuleRegistry ni en el núcleo: {desconocidos}"
        )

    def test_todo_modulo_real_pertenece_a_algun_grupo(self) -> None:
        reales = _nombres_reales()
        agrupados = {n for nombres in _GRUPOS_MODULOS.values()
                     for n in nombres}
        huerfanos = reales - agrupados
        assert not huerfanos, (
            f"módulos registrados que no aparecen en ningún grupo del "
            f"resumen de arranque: {huerfanos}"
        )

    def test_estado_grupos_no_pierde_grupos_con_nombres_reales(self) -> None:
        estados = {n: True for n in _nombres_reales() | _NUCLEO_NO_REGISTRADO}
        grupos_mostrados = {g for g, _ in _estado_grupos(estados)}
        assert grupos_mostrados == set(_GRUPOS_MODULOS.keys())


class TestRenderNoFalla:

    def test_mostrar_bootloader_con_estados_reales(self) -> None:
        console = Console(width=100, record=True)
        estados = {n: True for n in _nombres_reales()}
        mostrar_bootloader(console, "Unidad-Test", "2.3.0", "wlan0", estados)
        salida = console.export_text()
        assert "UNIDAD" in salida
        assert "Unidad-Test" in salida

    def test_mostrar_banner_incluye_proyecto_activo(self) -> None:
        console = Console(width=100, record=True)
        mostrar_banner(
            console, "Unidad-Test", "2.3.0", "wlan0", proyecto="Operacion-Alpha"
        )
        salida = console.export_text()
        assert "Operacion-Alpha" in salida
        assert "Unidad-Test" in salida
        assert "wlan0" in salida

    def test_mostrar_banner_sin_proyecto_no_muestra_fila(self) -> None:
        console = Console(width=100, record=True)
        mostrar_banner(console, "Unidad-Test", "2.3.0", "wlan0")
        salida = console.export_text()
        assert "PROYECTO" not in salida

    def test_mostrar_bootloader_modo_demo_sin_estados(self) -> None:
        console = Console(width=100, record=True)
        mostrar_bootloader(console, "Demo", "2.3.0",
                           "wlan0", estados_modulos=None)
        salida = console.export_text()
        total = len(MODULOS_BOOT)
        assert f"{total}/{total}" in salida


class TestArteAnubis:

    def test_todas_las_filas_tienen_el_mismo_ancho(self) -> None:
        anchos = {len(fila) for fila in ANUBIS_ART.splitlines()}
        assert len(anchos) == 1

    def test_arte_anubis_no_esta_vacio(self) -> None:
        assert len(ANUBIS_ART) > 0


class TestMonitorTelemetria:
    def test_snapshot_no_falla_y_devuelve_tipos_sanos(self) -> None:
        snap = MonitorTelemetria().snapshot()
        assert isinstance(snap, SnapshotSistema)
        assert 0.0 <= snap.cpu_pct <= 100.0
        assert 0.0 <= snap.ram_pct <= 100.0
        assert 0.0 <= snap.disco_pct <= 100.0
        assert snap.temperatura_c is None or snap.temperatura_c > -50.0

    def test_dos_lecturas_de_cpu_no_fallan(self) -> None:
        mon = MonitorTelemetria()
        primera = mon.cpu_pct()
        segunda = mon.cpu_pct()
        assert primera == 0.0
        assert 0.0 <= segunda <= 100.0


class TestRastroModulos:
    def test_cuadro_boot_muestra_el_modulo_actual(self) -> None:
        console = Console(width=100, record=True)
        console.print(_cuadro_boot(4, 10, "Mod4", True, False))
        salida = console.export_text()
        assert "Mod4" in salida
        assert "4/10" in salida

    def test_cuadro_boot_modulo_caido_se_marca(self) -> None:
        console = Console(width=100, record=True)
        console.print(_cuadro_boot(1, 10, "Mod1", False, False))
        salida = console.export_text()
        assert "Mod1" in salida
        assert "FALLO" in salida
