"""Shell interactiva de AnubisOS: reemplaza Prompt.ask() en el bucle principal.

Este módulo NO reemplaza rich para la salida -- ApexSentinel sigue usando
self.console para banners, tablas y logs exactamente igual que antes. Lo
único que cambia es la *entrada* de comandos: en vez de un `Prompt.ask()`
de una sola línea, se usa una `prompt_toolkit.PromptSession` con:

  - autocompletado anidado (``proyecto`` -> ``nuevo|cargar|lista|...``),
    envuelto en un `FuzzyCompleter` para que "pry" o "pro" sigan sugiriendo
    `proyecto` aunque el operador escriba rápido en un teclado pequeño;
  - historial persistente en ``~/.anubis_history`` (uno por usuario, no por
    sesión);
  - resaltado en vivo del primer token (verde si el comando existe en
    ``_command_map``, rojo si no) mediante un `Lexer` propio -- no un
    `PygmentsLexer`: Pygments está pensado para gramáticas formales
    (Python, SQL...), y aquí "válido" significa literalmente "está hoy en
    el dict de comandos", que puede cambiar en caliente con
    ``plugin reload``. Un lexer propio de una línea de código hace esa
    comprobación de membresía directamente, sin inventar una gramática que
    no existe. Si en algún momento quieres resaltar también argumentos con
    reglas de verdad (flags, IPs, rutas), eso sí es un caso legítimo para
    un lexer de Pygments -- te dejo el punto de extensión en
    ``ComandoLexer`` para cuando llegue ese momento.
  - barra inferior con proyecto activo, hora, estado del SOC y batería;
  - Ctrl+Espacio para forzar autocompletado, Ctrl+R para búsqueda inversa
    en el historial (ésta última ya viene en los keybindings "emacs" por
    defecto de PromptSession en cuanto le pasas un `history`; la vuelvo a
    enlazar explícitamente más abajo para que quede documentada y no
    dependa de que nadie sepa ese detalle de la librería).

Nota de integración importante (bloqueo del _ShutdownCoordinator):
--------------------------------------------------------------
``PromptSession.prompt()`` sigue siendo una llamada bloqueante -- igual que
el `Prompt.ask()` de rich que reemplaza -- así que no hace falta volver
asíncrono el bucle de `Main.py` para que esto funcione: se integra tal cual
en el `while not self._coordinator.is_shutdown:` que ya existe.

Lo que SÍ cambia es cómo llega la señal de "el operador quiere salir":
prompt_toolkit pone la terminal en modo raw y desactiva la bandera
``ISIG`` de termios mientras se está editando una línea, así que un
Ctrl+C ya **no** dispara el `SIGINT` que `ApexSentinel._registrar_senales`
tiene enganchado -- en vez de eso, prompt_toolkit lo captura él mismo y lo
reporta como una `KeyboardInterrupt` normal de Python, igual que ya pasa
con `EOFError` al presionar Ctrl+D. El bucle tiene que atrapar esa
excepción explícitamente (ver el ejemplo de integración en el mensaje);
si no lo haces, Ctrl+C durante la edición de una línea se queda sin
manejar y el `_ShutdownCoordinator` nunca se dispara con sus callbacks de
apagado ordenado.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import Completer, FuzzyCompleter, NestedCompleter
from prompt_toolkit.document import Document
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.history import FileHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.key_binding.bindings import named_commands
from prompt_toolkit.key_binding.key_processor import KeyPressEvent
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.styles import Style

if TYPE_CHECKING:
    # Import solo para tipos: Main.py es quien importa este módulo, así
    # que importar ApexSentinel aquí arriba (fuera de TYPE_CHECKING) sería
    # una importación circular.
    from Main import ApexSentinel

RUTA_HISTORIAL_DEFAULT: Path = Path.home() / ".anubis_history"

# Subcomandos conocidos de primer nivel, para que el autocompletado anidado
# sugiera "nuevo | cargar | lista | ..." después de "proyecto ". Si agregas
# un subcomando nuevo en core/cmd_sistema.py (o donde corresponda), agrégalo
# aquí también -- es la única fuente de verdad del autocompletado anidado,
# a propósito separada de la lógica de despacho para no acoplar ambas cosas.
SUBCOMANDOS: dict[str, tuple[str, ...]] = {
    "proyecto": ("nuevo", "cargar", "lista", "list", "estado", "cerrar"),
    "reporte": ("resumen", "timeline"),
    "job": ("resultado", "cancelar", "limpiar"),
    "jobs": ("resultado", "cancelar", "limpiar"),
    "plugin": ("reload", "ayuda", "confiar", "revocar"),
    "plugins": ("reload", "ayuda", "confiar", "revocar"),
    "soc": (
        "start",
        "iniciar",
        "on",
        "stop",
        "detener",
        "off",
        "bloqueos",
        "blocks",
        "bans",
        "desbloquear",
        "unblock",
        "status",
    ),
}

# Paleta: cian / acero / verde, acorde a los tags de rich que ya usa
# Main.py (steel_blue1, sea_green3, orange3...). prompt_toolkit no lee
# markup de rich, así que la paleta se repite aquí como hex.
ESTILO = Style.from_dict(
    {
        "": "#d6dbe0",  # texto base (acero claro)
        "cmd.valido": "#39ff9c bold",  # verde neón
        "cmd.invalido": "#ff5f5f bold",  # rojo
        "prompt.sistema": "#58d6ff bold",  # cian
        "prompt.proyecto": "#39ff9c",
        "completion-menu.completion": "bg:#10242b #8fb6c2",
        "completion-menu.completion.current": "bg:#1a4f5e #ffffff bold",
        "bottom-toolbar": "bg:#10242b #8fb6c2",
        "bottom-toolbar.proyecto": "bg:#10242b #39ff9c bold",
        "bottom-toolbar.soc-live": "bg:#10242b #ff5f5f bold",
        "bottom-toolbar.soc-sim": "bg:#10242b #ffd866 bold",
        "bottom-toolbar.soc-off": "bg:#10242b #6b7d85",
        "bottom-toolbar.bateria-baja": "bg:#10242b #ff5f5f bold",
        "bottom-toolbar.hora": "bg:#10242b #58d6ff",
    }
)


class ComandoLexer(Lexer):
    """Pinta el primer token de la línea en verde o rojo según si existe
    hoy en el dict de comandos (se reevalúa en cada tecla, así que refleja
    un `plugin reload` sin reiniciar la shell)."""

    def __init__(self, comandos_validos: Callable[[], frozenset[str]]) -> None:
        self._comandos_validos = comandos_validos

    def lex_document(
        self,
        document: Document,
    ) -> Callable[[int], list[tuple[str, str]]]:
        comandos = self._comandos_validos()

        def get_line(lineno: int) -> list[tuple[str, str]]:
            linea = document.lines[lineno]
            if not linea.strip():
                return [("", linea)]
            primer_token, _, resto = linea.partition(" ")
            estilo = (
                "class:cmd.valido"
                if primer_token.lower() in comandos
                else "class:cmd.invalido"
            )
            tokens: list[tuple[str, str]] = [(estilo, primer_token)]
            if resto:
                tokens.append(("", " " + resto))
            return tokens

        return get_line


class _CompletadorDinamico(Completer):
    """Envuelve un NestedCompleter y lo reconstruye solo cuando cambia el
    conjunto de comandos (por ejemplo tras `plugin reload`), en vez de
    reconstruirlo en cada tecla."""

    def __init__(self, comandos_fn: Callable[[], frozenset[str]]) -> None:
        self._comandos_fn = comandos_fn
        self._ultimo_set: frozenset[str] = frozenset()
        self._delegado: NestedCompleter = NestedCompleter.from_nested_dict({})

    def _refrescar_si_hace_falta(self) -> None:
        actuales = self._comandos_fn()
        if actuales == self._ultimo_set:
            return
        nested: dict[str, dict[str, None] | None] = {}
        for cmd in actuales:
            subs = SUBCOMANDOS.get(cmd)
            nested[cmd] = {s: None for s in subs} if subs else None
        self._delegado = NestedCompleter.from_nested_dict(nested)
        self._ultimo_set = actuales

    def get_completions(self, document: Document, complete_event: Any):
        self._refrescar_si_hace_falta()
        yield from self._delegado.get_completions(document, complete_event)


class TacticalShell:
    """Sesión de prompt_toolkit que reemplaza el `Prompt.ask()` del bucle
    principal de ApexSentinel. Se instancia una sola vez (en `ejecutar()`,
    por ejemplo) y se reutiliza en cada vuelta del `while`."""

    def __init__(
        self,
        sentinel: ApexSentinel,
        *,
        ruta_historial: Path | None = None,
    ) -> None:
        self._sentinel = sentinel
        historial = FileHistory(str(ruta_historial or RUTA_HISTORIAL_DEFAULT))
        self._session: PromptSession[str] = PromptSession(
            history=historial,
            completer=FuzzyCompleter(_CompletadorDinamico(self._comandos_validos)),
            complete_while_typing=True,
            lexer=ComandoLexer(self._comandos_validos),
            bottom_toolbar=self._bottom_toolbar,
            key_bindings=self._construir_keybindings(),
            style=ESTILO,
            refresh_interval=1.0,  # para que hora/batería en la barra avancen sin que el operador toque una tecla
        )

    # ── comandos conocidos (para el lexer y el completador) ─────────────
    def _comandos_validos(self) -> frozenset[str]:
        base = set(self._sentinel._command_map) | {"exit", "help", "?"}
        plugins = getattr(self._sentinel, "plugins", None)
        if plugins is not None:
            # Ajusta "comandos_registrados" al nombre real que exponga tu
            # PluginRegistry si difiere -- lo dejo defensivo a propósito
            # para no romper si todavía no existe ese método.
            listar = getattr(plugins, "comandos_registrados", None)
            if callable(listar):
                try:
                    base |= set(listar())
                except Exception:
                    pass
        return frozenset(base)

    # ── atajos de teclado ────────────────────────────────────────────────
    def _construir_keybindings(self) -> KeyBindings:
        kb = KeyBindings()

        @kb.add("c-space")
        def _forzar_autocompletado(event: KeyPressEvent) -> None:
            buf = event.current_buffer
            if buf.complete_state:
                buf.complete_next()
            else:
                buf.start_completion(select_first=False)

        @kb.add("c-r")
        def _busqueda_inversa(event: KeyPressEvent) -> None:
            # Explícito a propósito: re-enlaza el mismo comando que ya usan
            # los keybindings "emacs" por defecto de PromptSession, para
            # que quede documentado en el código y no dependa de que quien
            # lea esto conozca ese detalle interno de prompt_toolkit.
            named_commands.get_by_name("reverse-search-history").call(event)

        return kb

    # ── barra inferior ───────────────────────────────────────────────────
    def _bottom_toolbar(self) -> FormattedText:
        s = self._sentinel

        proyecto = "sin proyecto"
        gp = getattr(s, "gp", None)
        if gp is not None and getattr(gp, "proyecto_activo", None):
            proyecto = str(gp.proyecto_activo.nombre)

        soc = getattr(s, "soc", None)
        if soc is not None and soc.activo:
            modo = getattr(soc, "_modo", "")
            if "AUTÓNOMO" in modo:
                soc_txt, soc_estilo = "SOC: LIVE", "class:bottom-toolbar.soc-live"
            else:
                soc_txt, soc_estilo = "SOC: SIMULATE", "class:bottom-toolbar.soc-sim"
        else:
            soc_txt, soc_estilo = "SOC: OFF", "class:bottom-toolbar.soc-off"

        bateria_txt = "BAT: N/D"
        bateria_estilo = "class:bottom-toolbar"
        power = getattr(s, "power", None)
        if power is not None:
            try:
                nivel = power.get_battery_level()
            except Exception:
                nivel = None
            if nivel is not None:
                cargando = ""
                try:
                    cargando = " ⚡" if power.is_charging() else ""
                except Exception:
                    pass
                bateria_txt = f"BAT: {nivel}%{cargando}"
                if nivel <= 15 and not cargando:
                    bateria_estilo = "class:bottom-toolbar.bateria-baja"

        hora = time.strftime("%H:%M:%S")

        return FormattedText(
            [
                ("class:bottom-toolbar.proyecto", f" {proyecto} "),
                ("class:bottom-toolbar", "│ "),
                (soc_estilo, soc_txt),
                ("class:bottom-toolbar", " │ "),
                (bateria_estilo, bateria_txt),
                ("class:bottom-toolbar", " │ "),
                ("class:bottom-toolbar.hora", hora),
                ("class:bottom-toolbar", " "),
            ]
        )

    # ── mensaje del prompt (cian/acero/verde, igual que el prompt_str actual) ──
    def _mensaje_prompt(self) -> FormattedText:
        etiqueta = ""
        gp = getattr(self._sentinel, "gp", None)
        if gp is not None and getattr(gp, "proyecto_activo", None):
            etiqueta = f"[{gp.proyecto_activo.nombre}]"
        return FormattedText(
            [
                ("class:prompt.sistema", "AnubisOS"),
                ("", "@"),
                ("class:prompt.sistema", "Sentinel"),
                ("class:prompt.proyecto", etiqueta),
                ("class:prompt.sistema", "~# "),
            ]
        )

    def prompt(self) -> str:
        """Bloqueante, igual que el `Prompt.ask()` que reemplaza. Propaga
        `KeyboardInterrupt` (Ctrl+C) y `EOFError` (Ctrl+D) tal cual -- el
        llamador (el `while` de `Main.py`) debe atraparlas; ver la nota de
        integración en el docstring del módulo."""
        return self._session.prompt(self._mensaje_prompt()).strip()
