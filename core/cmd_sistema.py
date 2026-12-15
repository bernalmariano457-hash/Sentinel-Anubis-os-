from __future__ import annotations

from rich import box
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from core._base import _DomainBase
from core.roles import (
    OperatorError,
    OperatorStore,
    Permission,
    Role,
    required_permission,
)

_ROLES_ALIAS = {
    "admin": Role.ADMIN,
    "operador": Role.OPERATOR,
    "operator": Role.OPERATOR,
    "observador": Role.VIEWER,
    "viewer": Role.VIEWER,
}


class SistemaCommands(_DomainBase):

    def proyecto(self, args: list) -> None:
        if not self._modulo_ok("gp"):
            return
        sub = args[0] if args else ""
        acciones = {
            "nuevo": self.s.gp.crear_proyecto,
            "cargar": self.s.gp.cargar_proyecto,
            "lista": self.s.gp.listar_proyectos,
            "list": self.s.gp.listar_proyectos,
            "estado": self.s.gp.mostrar_resumen,
            "cerrar": self.s.gp.cerrar_proyecto,
        }
        accion = acciones.get(sub)
        if accion:
            accion()
        else:
            self.console.print(
                "[dim]Subcomandos: [bold white]nuevo | cargar | lista | estado | cerrar"
                "[/bold white][/dim]"
            )

    def reporte(self, args: list) -> None:
        if not self._modulo_ok("motor_rep"):
            return
        sub = args[0] if args else ""
        if sub == "resumen":
            self.s.motor_rep.generar_resumen_ejecutivo()
        elif sub == "timeline":
            self.s.motor_rep.generar_timeline()
        else:
            self.s.motor_rep.generar_reporte_completo()

    def jobs(self, args: list) -> None:
        if not self._modulo_ok("cola"):
            return
        sub = args[0] if args else ""
        if sub == "resultado" and len(args) > 1:
            self.s.cola.resultado(args[1])
        elif sub == "cancelar" and len(args) > 1:
            self.s.cola.cancelar(args[1])
        elif sub == "limpiar":
            self.s.cola.limpiar_completadas()
        else:
            self.s.cola.listar()

    def plugins(self, args: list) -> None:
        s = self.s
        if not self._modulo_ok("plugins"):
            return
        sub = args[0] if args else ""
        if sub == "reload":
            s.plugins.recargar()
        elif sub == "ayuda" and len(args) > 1:
            p = s.plugins._plugins.get(args[1])
            if p:
                self.console.print(Panel(p.ayuda(), border_style="green"))
            else:
                self.console.print(f"[red][!] Plugin '{args[1]}' no encontrado.[/red]")
        elif sub == "confiar" and len(args) > 1:
            s.plugins.confiar(args[1])
        elif sub == "revocar" and len(args) > 1:
            s.plugins.revocar(args[1])
        elif sub in ("confiar", "revocar"):
            self.console.print(f"[orange3]Uso: plugins {sub} <archivo.py>[/orange3]")
        else:
            s.plugins.listar()

    # ── operadores y roles ───────────────────────────────────────────────
    @staticmethod
    def _pedir_clave(mensaje: str) -> str:
        return Prompt.ask(mensaje, password=True)

    def _reautenticar(self, store: OperatorStore) -> bool:
        """Vuelve a pedir la clave de quien ejecuta, antes de cambiar accesos."""
        principal = self.s.acceso.principal
        if principal is None:
            return False
        clave = self._pedir_clave("[?] Tu contraseña para confirmar")
        if principal.legacy:
            from core.auth import _verificar

            almacenado = self.s.auth.hash_almacenado()
            ok = bool(almacenado) and _verificar(clave, almacenado)
        else:
            ok = store.authenticate(principal.operator_id, clave) is not None
        if not ok:
            self.console.print("[red][!] Contraseña incorrecta. Cancelado.[/red]")
            self.s.log.warning(
                f"Reautenticación fallida de {principal.operator_id}.", "RBAC"
            )
        return ok

    def _nueva_clave(self) -> str | None:
        nueva = self._pedir_clave("[?] Contraseña del operador")
        if nueva != self._pedir_clave("[?] Repite la contraseña"):
            self.console.print("[red][!] No coinciden. Cancelado.[/red]")
            return None
        return nueva

    def operador(self, args: list) -> None:
        store = OperatorStore()
        sub = args[0] if args else "lista"
        rest = args[1:]
        # Defensa en profundidad: el despachador ya filtra, esto cubre llamadas directas.
        if required_permission(
            "operador", [sub]
        ) is Permission.OPERATORS_MANAGE and not self.s.requiere(
            Permission.OPERATORS_MANAGE, f"operador {sub}"
        ):
            return
        try:
            if sub in ("yo", "whoami"):
                self._operador_yo()
            elif sub in ("lista", "list"):
                self._operador_lista(store)
            elif sub == "passwd":
                self._operador_passwd(store)
            elif sub in ("add", "agregar"):
                self._operador_add(store, rest)
            elif sub in ("rol", "role") and len(rest) == 2:
                if self._reautenticar(store):
                    store.set_role(rest[0], self._rol(rest[1]))
                    self._hecho(f"{rest[0]} ahora es {self._rol(rest[1]).value}.")
            elif sub in ("quitar", "remove") and len(rest) == 1:
                if rest[0] == self.s.operator_id:
                    raise OperatorError("No puedes quitarte a ti mismo.")
                if self._reautenticar(store):
                    store.remove(rest[0])
                    self._hecho(f"{rest[0]} eliminado.")
            elif sub in ("desactivar", "activar") and len(rest) == 1:
                if sub == "desactivar" and rest[0] == self.s.operator_id:
                    raise OperatorError("No puedes desactivarte a ti mismo.")
                if self._reautenticar(store):
                    store.set_disabled(rest[0], sub == "desactivar")
                    self._hecho(
                        f"{rest[0]} {'desactivado' if sub == 'desactivar' else 'activado'}."
                    )
            elif sub == "reset" and len(rest) == 1:
                if self._reautenticar(store):
                    nueva = self._nueva_clave()
                    if nueva is not None:
                        store.set_password(rest[0], nueva)
                        self._hecho(f"Contraseña de {rest[0]} restablecida.")
            else:
                self.console.print(
                    "[dim]Uso: [bold white]operador lista | yo | passwd | add <id> <rol> | "
                    "rol <id> <rol> | quitar <id> | desactivar <id> | activar <id> | "
                    "reset <id>[/bold white]\nRoles: admin, operador, observador[/dim]"
                )
        except OperatorError as e:
            self.console.print(f"[red][!] {e}[/red]")

    def _hecho(self, msg: str) -> None:
        self.console.print(f"[green][+] {msg}[/green]")
        self.s.log.audit(f"{self.s.operator_id}: {msg}", "RBAC")

    @staticmethod
    def _rol(texto: str) -> Role:
        try:
            return _ROLES_ALIAS[texto.lower()]
        except KeyError:
            raise OperatorError(
                f"Rol desconocido '{texto}'. Usa: admin, operador, observador."
            ) from None

    def _operador_yo(self) -> None:
        p = self.s.acceso.principal
        if p is None:
            self.console.print("[yellow]Sin identificar.[/yellow]")
            return
        modo = " (modo legado: un solo operador)" if p.legacy else ""
        self.console.print(
            f"[cyan]{p.operator_id}[/cyan] · rol [bold]{p.role.value}[/bold]{modo}"
        )

    def _operador_lista(self, store: OperatorStore) -> None:
        if not store.exists():
            self.console.print(
                "[dim]Modo de un solo operador. Para activar roles: "
                "[bold white]operador add <id> <rol>[/bold white][/dim]"
            )
            return
        t = Table(box=box.SIMPLE_HEAD, header_style="bold green")
        for col in ("ID", "Rol", "Nombre", "Estado"):
            t.add_column(col)
        for op in store.list():
            t.add_row(
                op["operator_id"],
                op["role"],
                op["display_name"],
                "[red]desactivado[/red]" if op["disabled"] else "activo",
            )
        self.console.print(t)

    def _operador_passwd(self, store: OperatorStore) -> None:
        p = self.s.acceso.principal
        if p is None or p.legacy or not store.exists():
            self.console.print(
                "[yellow][!] Disponible solo con operadores registrados. "
                "La clave maestra se cambia por su flujo habitual.[/yellow]"
            )
            return
        if not self._reautenticar(store):
            return
        nueva = self._nueva_clave()
        if nueva is not None:
            store.set_password(p.operator_id, nueva)
            self._hecho("Contraseña actualizada.")

    def _operador_add(self, store: OperatorStore, rest: list) -> None:
        if len(rest) != 2:
            raise OperatorError("Uso: operador add <id> <rol>")
        op_id, rol = rest[0], self._rol(rest[1])
        store.check_id(op_id)
        if not self._reautenticar(store):
            return
        nueva = self._nueva_clave()
        if nueva is None:
            return
        store.check_password(nueva)
        if not store.exists():
            # Primer operador extra: el actual pasa a ser admin registrado con la
            # misma contraseña maestra que ya usaba.
            actual = self.s.acceso.principal
            almacenado = self.s.auth.hash_almacenado()
            if actual is None or not almacenado:
                raise OperatorError(
                    "No se pudo leer la clave maestra para activar roles."
                )
            store.bootstrap(actual.operator_id, almacenado)
            self.console.print(
                f"[dim]Modo multi-operador activado; {actual.operator_id} queda como admin "
                f"(misma contraseña).[/dim]"
            )
        store.add(op_id, nueva, rol)
        self._hecho(f"Operador {op_id} creado con rol {rol.value}.")
        self._generar_llave(op_id)

    def _generar_llave(self, op_id: str) -> None:
        # La evidencia se firma con la llave Ed25519 del operador; sin ella no podrá firmar.
        try:
            from sentinel.integrity.keys import KeyManager

            KeyManager.generate(op_id, operator_id=op_id)
            self.console.print(
                f"[dim]Llave de firma Ed25519 creada para {op_id}.[/dim]"
            )
        except Exception as e:
            self.console.print(
                f"[yellow][!] No se pudo crear la llave de firma de {op_id}: {e}. "
                f"No podrá firmar evidencia hasta tenerla.[/yellow]"
            )
