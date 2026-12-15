"""Multi-operador con roles (RBAC) para Anubis OS.

Qué resuelve: antes cualquiera que entraba a Sentinel podía desbloquear IP,
detener el SOC o aprobar plugins. Ahora cada operador tiene su propia
contraseña y un rol, y las acciones sensibles piden un permiso concreto.

Qué NO resuelve (leer antes de confiar en esto): es separación a nivel de
aplicación. Todos los operadores comparten el mismo usuario del sistema
operativo, así que alguien con shell como ese usuario puede editar
``operators.json`` o leer las llaves del keyring. Protege contra errores,
uso indebido desde la propia interfaz y falta de atribución; para aislar de
verdad a personas que no se fían entre sí, hacen falta usuarios de SO
distintos (o máquinas distintas).

Modo legado: si no existe ``operators.json``, todo funciona como antes
(un único operador ``op-mariano`` con rol ADMIN tras la contraseña maestra).
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

# ── Modelo ───────────────────────────────────────────────────────────────


class Role(StrEnum):
    ADMIN = "admin"
    OPERATOR = "operador"
    VIEWER = "observador"


class Permission(StrEnum):
    SOC_START = "soc.start"
    SOC_STOP = "soc.stop"
    IP_UNBLOCK = "ip.unblock"
    PLUGIN_TRUST = "plugin.trust"
    OFFENSIVE = "tools.offensive"
    PANIC = "system.panic"
    OPERATORS_MANAGE = "operators.manage"


# Única tabla que define quién puede qué. Para cambiar la política se edita aquí.
ROLE_PERMISSIONS: Final[Mapping[Role, frozenset[Permission]]] = {
    Role.ADMIN: frozenset(Permission),
    Role.OPERATOR: frozenset({Permission.SOC_START, Permission.OFFENSIVE}),
    Role.VIEWER: frozenset(),
}

_SOC_ALIASES: Final = {
    "start": Permission.SOC_START,
    "iniciar": Permission.SOC_START,
    "on": Permission.SOC_START,
    "stop": Permission.SOC_STOP,
    "detener": Permission.SOC_STOP,
    "off": Permission.SOC_STOP,
    "desbloquear": Permission.IP_UNBLOCK,
    "unblock": Permission.IP_UNBLOCK,
}
_OFFENSIVE_CMDS: Final = frozenset({"phishing", "ducky", "eviltwin"})
_OPERADOR_ADMIN_SUBS: Final = frozenset(
    {
        "add",
        "agregar",
        "remove",
        "quitar",
        "rol",
        "role",
        "reset",
        "desactivar",
        "activar",
    }
)


def required_permission(cmd: str, args: list[str]) -> Permission | None:
    """Permiso que exige un comando de la consola, o None si es libre.

    Punto único de decisión: el despachador lo consulta antes de ejecutar.
    """
    if cmd == "soc":
        return _SOC_ALIASES.get(args[0] if args else "status")
    if cmd in ("plugin", "plugins"):
        return (
            Permission.PLUGIN_TRUST
            if (args and args[0] in ("confiar", "revocar"))
            else None
        )
    if cmd in ("operador", "operadores"):
        return (
            Permission.OPERATORS_MANAGE
            if (args and args[0] in _OPERADOR_ADMIN_SUBS)
            else None
        )
    if cmd in _OFFENSIVE_CMDS:
        return Permission.OFFENSIVE
    if cmd == "panic":
        return Permission.PANIC
    return None


@dataclass(frozen=True)
class Principal:
    operator_id: str
    role: Role
    legacy: bool = False  # True = modo de un solo operador, sin operators.json

    def can(self, perm: Permission) -> bool:
        return perm in ROLE_PERMISSIONS[self.role]


class ControlAcceso:
    """Identidad de la sesión y verificación de permisos. Falla cerrado:
    sin identidad (antes del login) no se puede nada."""

    def __init__(self, console: Any = None, log: Any = None) -> None:
        self.principal: Principal | None = None
        self._console = console
        self._log = log

    def puede(self, perm: Permission) -> bool:
        return self.principal is not None and self.principal.can(perm)

    def requiere(self, perm: Permission, accion: str = "") -> bool:
        if self.puede(perm):
            return True
        quien = self.principal.operator_id if self.principal else "sin identificar"
        rol = self.principal.role.value if self.principal else "-"
        if self._console is not None:
            self._console.print(
                f"[red][!] Permiso denegado:[/red] '{accion or perm.value}' requiere "
                f"[bold]{perm.value}[/bold] (tu rol: {rol})."
            )
        if self._log is not None:
            self._log.warning(
                f"Permiso denegado a {quien} ({rol}): {accion or perm.value}", "RBAC"
            )
        return False


# ── Almacén de operadores ────────────────────────────────────────────────

_ID_RE: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
MIN_PASSWORD_LEN: Final = 8
MAX_FALLOS: Final = 5
BLOQUEO_SEG: Final = 300


class OperatorError(Exception):
    """Error de gestión de operadores (mensaje apto para mostrar)."""


def default_path() -> Path:
    # Mismo directorio (ignorado por git) que las credenciales maestras.
    return Path(__file__).resolve().parent / "data" / "security" / "operators.json"


class OperatorStore:
    def __init__(
        self,
        path: Path | None = None,
        hash_fn: Callable[[str], str] | None = None,
        verify_fn: Callable[[str, str], bool] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path) if path else default_path()
        if hash_fn is None or verify_fn is None:
            from core.auth import (  # mismo esquema que la clave maestra
                _hash,
                _verificar,
            )

            hash_fn, verify_fn = hash_fn or _hash, verify_fn or _verificar
        self._hash, self._verify, self._clock = hash_fn, verify_fn, clock

    # -- persistencia
    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            ops = data["operators"]
            if not isinstance(ops, dict):
                raise TypeError
            for rec in ops.values():
                Role(rec["role"])
                rec["hash"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            # Archivo roto: NO se trata como vacío (eso devolvería el modo legado
            # con todo el mundo como admin). Se aborta con un error claro.
            raise OperatorError(
                f"{self.path.name} está dañado ({e}); restáuralo de un respaldo."
            ) from e
        return ops

    def _save(self, ops: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(
                {"version": 1, "operators": ops}, fh, indent=2, ensure_ascii=False
            )
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    # -- consultas
    def exists(self) -> bool:
        """True si el modo multi-operador está activo."""
        return self.path.exists()

    def list(self) -> list[dict[str, Any]]:
        return [
            {
                "operator_id": k,
                "role": v["role"],
                "display_name": v.get("display_name", k),
                "disabled": bool(v.get("disabled")),
                "created_at": v.get("created_at", ""),
            }
            for k, v in sorted(self._load().items())
        ]

    def get(self, operator_id: str) -> Principal | None:
        rec = self._load().get(operator_id)
        if rec is None or rec.get("disabled"):
            return None
        return Principal(operator_id, Role(rec["role"]))

    # -- validación
    @staticmethod
    def check_id(operator_id: str) -> None:
        if not _ID_RE.match(operator_id):
            raise OperatorError(
                "operator_id inválido: minúsculas, números, '-' o '_' (2 a 32 caracteres)."
            )

    @staticmethod
    def check_password(password: str) -> None:
        if len(password) < MIN_PASSWORD_LEN:
            raise OperatorError(
                f"La contraseña debe tener al menos {MIN_PASSWORD_LEN} caracteres."
            )

    @staticmethod
    def _admins_activos(ops: dict[str, dict[str, Any]], excluyendo: str = "") -> int:
        return sum(
            1
            for k, v in ops.items()
            if k != excluyendo
            and v["role"] == Role.ADMIN.value
            and not v.get("disabled")
        )

    # -- escritura
    def bootstrap(
        self, admin_id: str, password_hash: str, display_name: str = ""
    ) -> None:
        """Activa el modo multi-operador inscribiendo al operador actual como ADMIN
        con su hash existente (su contraseña no cambia)."""
        if self.exists():
            raise OperatorError("El modo multi-operador ya está activo.")
        self.check_id(admin_id)
        self._save(
            {
                admin_id: self._record(
                    Role.ADMIN, password_hash, display_name or admin_id
                )
            }
        )

    def _record(
        self, role: Role, password_hash: str, display_name: str
    ) -> dict[str, Any]:
        return {
            "role": role.value,
            "hash": password_hash,
            "display_name": display_name,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "disabled": False,
            "fallos": 0,
            "bloqueado_hasta": 0.0,
        }

    def add(
        self, operator_id: str, password: str, role: Role, display_name: str = ""
    ) -> None:
        self.check_id(operator_id)
        self.check_password(password)
        ops = self._load()
        if operator_id in ops:
            raise OperatorError(f"El operador '{operator_id}' ya existe.")
        ops[operator_id] = self._record(
            role, self._hash(password), display_name or operator_id
        )
        self._save(ops)

    def _require(
        self, ops: dict[str, dict[str, Any]], operator_id: str
    ) -> dict[str, Any]:
        if operator_id not in ops:
            raise OperatorError(f"El operador '{operator_id}' no existe.")
        return ops[operator_id]

    def set_role(self, operator_id: str, role: Role) -> None:
        ops = self._load()
        rec = self._require(ops, operator_id)
        if (
            rec["role"] == Role.ADMIN.value
            and role is not Role.ADMIN
            and not rec.get("disabled")
            and self._admins_activos(ops, operator_id) == 0
        ):
            raise OperatorError("No se puede quitar el último administrador activo.")
        rec["role"] = role.value
        self._save(ops)

    def set_disabled(self, operator_id: str, disabled: bool) -> None:
        ops = self._load()
        rec = self._require(ops, operator_id)
        if (
            disabled
            and rec["role"] == Role.ADMIN.value
            and not rec.get("disabled")
            and self._admins_activos(ops, operator_id) == 0
        ):
            raise OperatorError(
                "No se puede desactivar al último administrador activo."
            )
        rec["disabled"] = disabled
        self._save(ops)

    def remove(self, operator_id: str) -> None:
        ops = self._load()
        rec = self._require(ops, operator_id)
        if (
            rec["role"] == Role.ADMIN.value
            and not rec.get("disabled")
            and self._admins_activos(ops, operator_id) == 0
        ):
            raise OperatorError("No se puede eliminar al último administrador activo.")
        del ops[operator_id]
        self._save(ops)

    def set_password(self, operator_id: str, new_password: str) -> None:
        self.check_password(new_password)
        ops = self._load()
        rec = self._require(ops, operator_id)
        rec["hash"] = self._hash(new_password)
        rec["fallos"], rec["bloqueado_hasta"] = 0, 0.0
        self._save(ops)

    # -- autenticación (con bloqueo temporal ante intentos fallidos)
    def authenticate(self, operator_id: str, password: str) -> Principal | None:
        ops = self._load()
        rec = ops.get(operator_id)
        if rec is None or rec.get("disabled"):
            # Mismo trabajo que un intento real para no revelar si el id existe.
            self._verify(password, self._hash("x" * MIN_PASSWORD_LEN))
            return None
        ahora = self._clock()
        if rec.get("bloqueado_hasta", 0.0) > ahora:
            return None
        if self._verify(password, rec["hash"]):
            if rec.get("fallos"):
                rec["fallos"], rec["bloqueado_hasta"] = 0, 0.0
                self._save(ops)
            return Principal(operator_id, Role(rec["role"]))
        rec["fallos"] = int(rec.get("fallos", 0)) + 1
        if rec["fallos"] >= MAX_FALLOS:
            rec["fallos"], rec["bloqueado_hasta"] = 0, ahora + BLOQUEO_SEG
        self._save(ops)
        return None

    def locked_for(self, operator_id: str) -> int:
        rec = self._load().get(operator_id)
        if rec is None:
            return 0
        return max(0, int(rec.get("bloqueado_hasta", 0.0) - self._clock()))


# ── Identificación al iniciar sesión ─────────────────────────────────────

ENV_OPERATOR: Final = "SENTINEL_OPERATOR"
ANONIMO: Final = Principal("anonymous", Role.VIEWER)


def identificar(
    store: OperatorStore,
    *,
    interactive: bool,
    legacy_id: str,
    ask_id: Callable[[], str],
    ask_password: Callable[[], str],
    say: Callable[[str], None] = print,
    env: Mapping[str, str] | None = None,
    max_intentos: int = 3,
) -> Principal | None:
    """Devuelve quién es el operador de esta sesión, o None si se le niega el acceso.

    - Sin operators.json: modo legado, ``legacy_id`` como ADMIN (nada cambia).
    - Interactivo: id + contraseña propios.
    - No interactivo (systemd, cron): el operador viene de SENTINEL_OPERATOR sin
      contraseña (quien controla el entorno del proceso ya controla el equipo);
      si falta o no existe, queda como observador anónimo.
    """
    if not store.exists():
        return Principal(legacy_id, Role.ADMIN, legacy=True)

    if not interactive:
        nombre = (
            (env if env is not None else os.environ)
            .get(ENV_OPERATOR, "")
            .strip()
            .lower()
        )
        return store.get(nombre) or ANONIMO

    for _ in range(max_intentos):
        operator_id = ask_id().strip().lower()
        espera = store.locked_for(operator_id)
        if espera:
            say(f"Operador bloqueado temporalmente ({espera}s).")
            continue
        principal = store.authenticate(operator_id, ask_password())
        if principal is not None:
            return principal
        say("Operador o contraseña incorrectos.")
    return None
