from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

if TYPE_CHECKING:
    from Main import ApexSentinel

log = logging.getLogger("sentinel.plugins")

_PLUGINS_PATH = Path("plugins")
_ARCHIVO_CONFIANZA = _PLUGINS_PATH / ".confianza.json"


def _sha256_archivo(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


_PLUGIN_EJEMPLO = """\
from core.PluginSystem import PluginBase

class EjemploPlugin(PluginBase):
    NOMBRE      = "ejemplo"
    VERSION     = "1.0"
    DESCRIPCION = "Plugin de demostración del sistema"
    AUTOR       = "AnubisOS"
    COMANDOS    = ["hola", "ejemplo"]

    def ejecutar(self, comando: str, args: list[str] | None = None) -> None:
        if comando == "hola":
            self.console.print("[green]¡Hola desde el plugin de ejemplo![/green]")
        elif comando == "ejemplo":
            self.console.print(
                f"[cyan]Plugin:[/cyan] {self.NOMBRE} v{self.VERSION}\\n"
                f"[cyan]Args:[/cyan]   {args}"
            )
            if self.sentinel.gp.proyecto_activo:
                self.sentinel.gp.registrar_evidencia(
                    "plugin_ejemplo", "Comando de ejemplo ejecutado", {"args": args}
                )
"""


class PluginBase:

    NOMBRE = "plugin_base"
    VERSION = "1.0"
    DESCRIPCION = "Plugin base sin descripción"
    AUTOR = "Anónimo"
    COMANDOS: ClassVar[list[str]] = []

    def __init__(self, sentinel: ApexSentinel) -> None:
        self.sentinel = sentinel
        self.console = sentinel.console

    def ejecutar(self, comando: str, args: list[str] | None = None) -> None:
        raise NotImplementedError(
            f"El plugin '{self.NOMBRE}' debe implementar ejecutar()"
        )

    def ayuda(self) -> str:
        cmds = ", ".join(self.COMANDOS) if self.COMANDOS else "ninguno"
        return (
            f"Plugin: {self.NOMBRE} v{self.VERSION}\n"
            f"Autor:  {self.AUTOR}\n"
            f"Desc:   {self.DESCRIPCION}\n"
            f"Cmds:   {cmds}"
        )


class GestorPlugins:

    def __init__(self, sentinel: ApexSentinel) -> None:
        self.sentinel = sentinel
        # Usar el Console del sentinel — no crear uno global a nivel de módulo.
        self._console: Console = sentinel.console
        self._plugins: dict[str, PluginBase] = {}
        self._comandos: dict[str, PluginBase] = {}
        _PLUGINS_PATH.mkdir(parents=True, exist_ok=True)
        primera_vez = not _ARCHIVO_CONFIANZA.exists()
        self._confianza: dict[str, dict[str, str]] = self._cargar_confianza()
        if primera_vez:
            # Primera vez que corre este control de confianza en este
            # repo/instalación: lo que YA estaba en la carpeta ya se venía
            # ejecutando sin preguntar (modelo anterior), así que se hereda
            # como confiable en bloque — esto no baja el nivel de seguridad
            # respecto a antes. Solo lo que se agregue o modifique desde
            # ahora pedirá confirmación.
            for archivo in sorted(_PLUGINS_PATH.glob("*.py")):
                if not archivo.name.startswith("_"):
                    self._aprobar(
                        archivo.name,
                        _sha256_archivo(archivo),
                        "preexistente al activar el control de confianza",
                    )
        self._crear_readme_plugins()

    # ── confianza de plugins (anti supply-chain) ─────────────────────────
    # El código de un plugin corre con los mismos permisos que Sentinel
    # (acceso al vault, a las llaves, al micrófono…). Antes se ejecutaba
    # cualquier .py colocado en la carpeta sin preguntar. Ahora cada archivo
    # se identifica por el hash de su contenido: si es nuevo o cambió desde
    # la última vez, hace falta una confirmación explícita del operador
    # antes de ejecutarlo. Esto NO es una sandbox — un plugin aprobado sigue
    # teniendo acceso total — pero cierra la puerta de "lo dejé caer en la
    # carpeta y se ejecutó solo", que es el vector más barato de abusar.
    @staticmethod
    def _cargar_confianza() -> dict[str, dict[str, str]]:
        if not _ARCHIVO_CONFIANZA.exists():
            return {}
        try:
            datos = json.loads(_ARCHIVO_CONFIANZA.read_text(encoding="utf-8"))
            if not isinstance(datos, dict):
                raise ValueError("formato inesperado")
            return datos
        except (OSError, ValueError, UnicodeDecodeError) as e:
            # Si el archivo de confianza está corrupto, se trata como vacío
            # (todo vuelve a pedir aprobación) en vez de confiar en todo o
            # reventar el arranque.
            log.warning(f"No se pudo leer {_ARCHIVO_CONFIANZA.name}: {e}")
            return {}

    def _guardar_confianza(self) -> None:
        try:
            _ARCHIVO_CONFIANZA.write_text(
                json.dumps(self._confianza, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError as e:
            log.warning(f"No se pudo guardar {_ARCHIVO_CONFIANZA.name}: {e}")

    def _aprobar(self, nombre_archivo: str, sha256: str, motivo: str) -> None:
        self._confianza[nombre_archivo] = {
            "sha256": sha256,
            "aprobado_en": datetime.now(UTC).isoformat(timespec="seconds"),
            "aprobado_por": getattr(self.sentinel, "operator_id", "desconocido"),
            "motivo": motivo,
        }
        self._guardar_confianza()

    def _puede_aprobar(self, accion: str) -> bool:
        """Solo quien tenga PLUGIN_TRUST aprueba o revoca. Antes del login no hay
        identidad, así que nadie puede aprobar nada desde el teclado de arranque.
        Un sentinel sin control de acceso (dobles de prueba) no se restringe."""
        requiere = getattr(self.sentinel, "requiere", None)
        if requiere is None:
            return True
        from core.roles import Permission

        return bool(requiere(Permission.PLUGIN_TRUST, accion))

    def confiar(self, nombre_archivo: str) -> bool:
        """Aprueba un plugin SIN ejecutarlo. Usa 'plugins reload' después."""
        if not self._puede_aprobar(f"plugins confiar {nombre_archivo}"):
            return False
        ruta = _PLUGINS_PATH / nombre_archivo
        if not ruta.is_file():
            self._console.print(f"[red][!] No existe 'plugins/{nombre_archivo}'.[/red]")
            return False
        self._aprobar(nombre_archivo, _sha256_archivo(ruta), "aprobado manualmente")
        self._console.print(
            f"[green][+] '{nombre_archivo}' aprobado.[/green] "
            f"Usa [bold white]plugins reload[/bold white] para cargarlo."
        )
        return True

    def revocar(self, nombre_archivo: str) -> bool:
        """Quita la aprobación. El plugin seguirá cargado hasta 'plugins reload'."""
        if not self._puede_aprobar(f"plugins revocar {nombre_archivo}"):
            return False
        if self._confianza.pop(nombre_archivo, None) is None:
            self._console.print(
                f"[yellow][!] '{nombre_archivo}' no estaba aprobado.[/yellow]"
            )
            return False
        self._guardar_confianza()
        self._console.print(
            f"[green][+] Confianza revocada para '{nombre_archivo}'.[/green] "
            f"Usa [bold white]plugins reload[/bold white] para quitarlo de memoria."
        )
        return True

    def _autorizado(self, ruta: Path) -> bool:
        actual = _sha256_archivo(ruta)
        previo = self._confianza.get(ruta.name)
        if previo is not None and previo.get("sha256") == actual:
            return True

        es_nuevo = previo is None
        self._console.print(
            Panel(
                (
                    f"[yellow]'{ruta.name}' es un plugin nuevo.[/yellow]"
                    if es_nuevo
                    else f"[red]'{ruta.name}' CAMBIÓ[/red] desde que fue aprobado "
                    f"({previo.get('aprobado_en', '?')})."
                )
                + "\n\n"
                f"sha256: [dim]{actual}[/dim]\n\n"
                "Un plugin corre con los mismos permisos que Sentinel "
                "(vault, llaves, red). Revísalo antes de confiar en él.",
                title="[bold red]PLUGIN SIN APROBAR[/bold red]",
                border_style="red",
            )
        )

        puede = getattr(self.sentinel, "puede", None)
        if puede is not None:
            from core.roles import Permission

            if not puede(Permission.PLUGIN_TRUST):
                # Sin permiso (o sin login todavía) ni siquiera se pregunta.
                log.warning(
                    f"Plugin '{ruta.name}' omitido: sin permiso para aprobarlo."
                )
                self._console.print(
                    f"[yellow][!] Omitido: un administrador debe aprobarlo con "
                    f"[bold white]plugins confiar {ruta.name}[/bold white] "
                    f"tras iniciar sesión.[/yellow]"
                )
                return False

        if not sys.stdin.isatty():
            log.warning(
                f"Plugin '{ruta.name}' omitido: no aprobado y no hay "
                f"terminal interactiva para preguntar."
            )
            self._console.print(
                f"[yellow][!] Omitido (sin terminal interactiva). Apruébalo con "
                f"[bold white]plugins confiar {ruta.name}[/bold white].[/yellow]"
            )
            return False

        try:
            resp = (
                self._console.input(
                    "[bold yellow]¿Confías en este plugin y lo ejecutas? (s/N): "
                    "[/bold yellow]"
                )
                .strip()
                .lower()
            )
        except (KeyboardInterrupt, EOFError):
            resp = ""

        if resp not in ("s", "si", "sí", "y", "yes"):
            self._console.print(f"[dim]'{ruta.name}' no cargado.[/dim]")
            return False

        self._aprobar(
            ruta.name,
            actual,
            (
                "aprobado interactivamente al cargar"
                if es_nuevo
                else "re-aprobado tras un cambio"
            ),
        )
        return True

    def cargar_todos(self) -> int:
        cargados = con_error = 0
        for archivo in sorted(_PLUGINS_PATH.glob("*.py")):
            if archivo.name.startswith("_"):
                continue
            if self._cargar_archivo(archivo):
                cargados += 1
            else:
                con_error += 1
        self._console.print(
            f"[dim][plugins] {cargados} cargados, {con_error} con error.[/dim]"
        )
        return cargados

    def recargar(self) -> None:
        self._plugins.clear()
        self._comandos.clear()
        n = self.cargar_todos()
        self._console.print(f"[green][+] Plugins recargados: {n}[/green]")

    def _cargar_archivo(self, ruta: Path) -> bool:
        nombre_modulo = ruta.stem
        if not self._autorizado(ruta):
            return False
        try:
            spec = importlib.util.spec_from_file_location(nombre_modulo, ruta)
            modulo = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(modulo)

            clase_plugin = None
            for attr_name in dir(modulo):
                attr = getattr(modulo, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, PluginBase)
                    and attr is not PluginBase
                ):
                    clase_plugin = attr
                    break

            if clase_plugin is None:
                self._console.print(
                    f"[yellow][!] {ruta.name}: no contiene clase que herede PluginBase.[/yellow]"
                )
                return False

            instancia = clase_plugin(self.sentinel)
            self._plugins[instancia.NOMBRE] = instancia

            for cmd in instancia.COMANDOS:
                if cmd in self._comandos:
                    self._console.print(
                        f"[yellow][!] Conflicto: comando '{cmd}' ya registrado. "
                        f"Plugin '{ruta.name}' no lo sobrescribe.[/yellow]"
                    )
                else:
                    self._comandos[cmd] = instancia

            self._console.print(
                f"[dim][plugin][/dim] [green]{instancia.NOMBRE}[/green] "
                f"v{instancia.VERSION} — {instancia.DESCRIPCION}"
            )
            log.info(f"Plugin cargado: {instancia.NOMBRE} v{instancia.VERSION}")
            return True

        except Exception as e:
            self._console.print(f"[red][!] Error cargando {ruta.name}: {e}[/red]")
            log.warning(f"Error cargando plugin {ruta.name}: {e}")
            return False

    def tiene_comando(self, comando: str) -> bool:
        return comando in self._comandos

    def ejecutar_comando(self, comando: str, args: list[str] | None = None) -> bool:
        if comando not in self._comandos:
            return False
        try:
            self._comandos[comando].ejecutar(comando, args or [])
        except KeyboardInterrupt:
            self._console.print("\n[yellow][!] Plugin cancelado.[/yellow]")
        except Exception as e:
            self._console.print(f"[red][!] Error en plugin '{comando}': {e}[/red]")
            log.error(f"Plugin '{comando}' error: {e}")
        return True

    def listar(self) -> None:
        if not self._plugins:
            self._console.print(
                Panel(
                    f"[dim]No hay plugins cargados.\n"
                    f"Coloca archivos .py en la carpeta '{_PLUGINS_PATH}/'[/dim]",
                    title="PLUGINS",
                    border_style="dim",
                )
            )
            return

        tabla = Table(
            box=box.SIMPLE_HEAD, header_style="bold cyan", show_edge=False, expand=True
        )
        tabla.add_column("Plugin", style="green", min_width=15)
        tabla.add_column("Versión", style="dim", width=8, justify="center")
        tabla.add_column("Comandos", style="yellow", min_width=15)
        tabla.add_column("Descripción", style="white")
        tabla.add_column("Autor", style="dim", min_width=10)

        for p in self._plugins.values():
            cmds = ", ".join(p.COMANDOS) if p.COMANDOS else "—"
            tabla.add_row(p.NOMBRE, p.VERSION, cmds, p.DESCRIPCION, p.AUTOR)

        self._console.print(
            Panel(tabla, title="[bold]PLUGINS CARGADOS[/bold]", border_style="green")
        )

    def _crear_readme_plugins(self) -> None:
        readme = _PLUGINS_PATH / "README.md"
        if not readme.exists():
            readme.write_text(
                "# AnubisOS — Plugin System\n\n"
                "Coloca tus plugins en esta carpeta. Se cargan automáticamente al iniciar.\n\n"
                "## Estructura mínima\n\n"
                "```python\n"
                "from core.PluginSystem import PluginBase\n\n"
                "class MiPlugin(PluginBase):\n"
                '    NOMBRE      = "mi_plugin"\n'
                '    VERSION     = "1.0"\n'
                '    DESCRIPCION = "Hace algo útil"\n'
                '    AUTOR       = "Tu nombre"\n'
                '    COMANDOS    = ["micomando"]\n\n'
                "    def ejecutar(self, comando: str, args: list[str] | None = None):\n"
                '        self.console.print(f"Hola desde {self.NOMBRE}")\n'
                "```\n\n"
                "## Comandos de gestión\n\n"
                "- `plugins`               → Lista plugins cargados\n"
                "- `plugins reload`        → Recarga sin reiniciar\n"
                "- `plugins ayuda <nombre>` → Ayuda de un plugin\n",
                encoding="utf-8",
            )

        ejemplo = _PLUGINS_PATH / "ejemplo_plugin.py"
        if not ejemplo.exists():
            ejemplo.write_text(_PLUGIN_EJEMPLO, encoding="utf-8")

        # El de ejemplo lo escribe el propio Sentinel, no es una adición de
        # terceros: se aprueba solo para no interrumpir el arranque. Esto
        # cubre tanto la instalación nueva (recién escrito arriba) como una
        # actualización sobre un repo que ya traía el archivo de antes. Si
        # alguien editó ese archivo, su contenido ya no coincide con la
        # plantilla y SÍ se le preguntará, como a cualquier otro plugin.
        if ejemplo.name not in self._confianza:
            es_la_plantilla_original = (
                ejemplo.read_text(encoding="utf-8", errors="ignore") == _PLUGIN_EJEMPLO
            )
            if es_la_plantilla_original:
                self._aprobar(
                    ejemplo.name,
                    _sha256_archivo(ejemplo),
                    "plugin de ejemplo incluido con Sentinel",
                )
