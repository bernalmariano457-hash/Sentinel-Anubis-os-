"""Pruebas de roles y permisos (core/roles.py y sus puntos de aplicación)."""
from __future__ import annotations

import json
import types
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

import core.cmd_sistema as cs
import core.PluginSystem as ps
from core import roles
from core.roles import (
    ANONIMO,
    BLOQUEO_SEG,
    MAX_FALLOS,
    ControlAcceso,
    OperatorError,
    OperatorStore,
    Permission,
    Principal,
    Role,
    identificar,
    required_permission,
)
from core.soc_manager import SOCManager

ADMIN = Principal("root", Role.ADMIN)
OPER = Principal("alice", Role.OPERATOR)
VIEW = Principal("bob", Role.VIEWER)


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _hash(p: str) -> str:
    return "h:" + p[::-1]


def _verify(p: str, h: str) -> bool:
    return h == _hash(p)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def store(tmp_path: Path, clock: FakeClock) -> OperatorStore:
    return OperatorStore(tmp_path / "operators.json", _hash, _verify, clock)


def _acceso(principal: Principal | None) -> tuple[ControlAcceso, Console, list[str]]:
    consola = Console(record=True, width=120, force_terminal=False)
    avisos: list[str] = []
    log = types.SimpleNamespace(warning=lambda m, *a, **k: avisos.append(m))
    ctl = ControlAcceso(consola, log)
    ctl.principal = principal
    return ctl, consola, avisos


# ── política ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize(("cmd", "args", "esperado"), [
    ("soc", ["stop"], Permission.SOC_STOP),
    ("soc", ["detener"], Permission.SOC_STOP),
    ("soc", ["off"], Permission.SOC_STOP),
    ("soc", ["desbloquear", "1.2.3.4"], Permission.IP_UNBLOCK),
    ("soc", ["unblock", "--todo"], Permission.IP_UNBLOCK),
    ("soc", ["start"], Permission.SOC_START),
    ("soc", ["iniciar", "--live"], Permission.SOC_START),
    ("soc", [], None),
    ("soc", ["status"], None),
    ("soc", ["bloqueos"], None),
    ("plugins", ["confiar", "x.py"], Permission.PLUGIN_TRUST),
    ("plugin", ["revocar", "x.py"], Permission.PLUGIN_TRUST),
    ("plugins", ["reload"], None),
    ("plugins", [], None),
    ("operador", ["add", "a", "admin"], Permission.OPERATORS_MANAGE),
    ("operadores", ["reset", "a"], Permission.OPERATORS_MANAGE),
    ("operador", ["lista"], None),
    ("operador", ["passwd"], None),
    ("operador", ["yo"], None),
    ("phishing", [], Permission.OFFENSIVE),
    ("btjam", [], Permission.OFFENSIVE),
    ("panic", [], Permission.PANIC),
    ("status", [], None),
    ("nada", [], None),
])
def test_politica_de_comandos(cmd: str, args: list[str], esperado: Permission | None) -> None:
    assert required_permission(cmd, args) is esperado


def test_matriz_de_roles() -> None:
    assert all(ADMIN.can(p) for p in Permission)
    assert OPER.can(Permission.SOC_START)
    for p in (Permission.SOC_STOP, Permission.IP_UNBLOCK, Permission.PLUGIN_TRUST,
              Permission.PANIC, Permission.OPERATORS_MANAGE):
        assert not OPER.can(p)
    assert not any(VIEW.can(p) for p in Permission)


def test_sin_identidad_todo_denegado_y_se_registra() -> None:
    ctl, consola, avisos = _acceso(None)
    assert not ctl.puede(Permission.SOC_START)
    assert not ctl.requiere(Permission.SOC_STOP, "soc stop")
    assert "denegado" in consola.export_text().lower()
    assert avisos and "sin identificar" in avisos[0]


def test_requiere_concede_en_silencio_al_autorizado() -> None:
    ctl, consola, avisos = _acceso(ADMIN)
    assert ctl.requiere(Permission.IP_UNBLOCK, "x")
    assert consola.export_text() == "" and not avisos


# ── almacén ──────────────────────────────────────────────────────────────
def test_alta_y_autenticacion(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    assert store.authenticate("alice", "clave-larga-1") == OPER
    assert store.authenticate("alice", "otra-clave-xx") is None
    assert store.authenticate("nadie", "clave-larga-1") is None


def test_no_guarda_la_clave_en_claro_y_el_archivo_es_privado(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    assert "clave-larga-1" not in store.path.read_text(encoding="utf-8")
    assert (store.path.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("bad", ["", "A", "Alice", "a b", "../x", "x" * 33, "-ab"])
def test_id_invalido(store: OperatorStore, bad: str) -> None:
    with pytest.raises(OperatorError):
        store.add(bad, "clave-larga-1", Role.VIEWER)


def test_clave_corta_y_duplicado(store: OperatorStore) -> None:
    with pytest.raises(OperatorError):
        store.add("alice", "corta", Role.VIEWER)
    store.add("alice", "clave-larga-1", Role.VIEWER)
    with pytest.raises(OperatorError, match="ya existe"):
        store.add("alice", "clave-larga-2", Role.VIEWER)


def test_nunca_se_queda_sin_administrador(store: OperatorStore) -> None:
    store.bootstrap("root", _hash("clave-maestra"))
    with pytest.raises(OperatorError, match="último"):
        store.set_role("root", Role.OPERATOR)
    with pytest.raises(OperatorError, match="último"):
        store.set_disabled("root", True)
    with pytest.raises(OperatorError, match="último"):
        store.remove("root")
    store.add("root2", "clave-larga-1", Role.ADMIN)
    store.remove("root")  # ahora sí: queda otro admin
    assert [o["operator_id"] for o in store.list()] == ["root2"]


def test_un_admin_desactivado_no_cuenta_como_admin_activo(store: OperatorStore) -> None:
    store.bootstrap("root", _hash("clave-maestra"))
    store.add("root2", "clave-larga-1", Role.ADMIN)
    store.set_disabled("root2", True)
    with pytest.raises(OperatorError, match="último"):
        store.remove("root")


def test_desactivado_no_entra(store: OperatorStore) -> None:
    store.bootstrap("root", _hash("clave-maestra"))
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    store.set_disabled("alice", True)
    assert store.authenticate("alice", "clave-larga-1") is None
    assert store.get("alice") is None
    store.set_disabled("alice", False)
    assert store.authenticate("alice", "clave-larga-1") == OPER


def test_bloqueo_temporal_tras_fallos(store: OperatorStore, clock: FakeClock) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    for _ in range(MAX_FALLOS):
        assert store.authenticate("alice", "mala-mala-mala") is None
    assert store.locked_for("alice") > 0
    # Bloqueado: ni la clave correcta pasa.
    assert store.authenticate("alice", "clave-larga-1") is None
    clock.t += BLOQUEO_SEG + 1
    assert store.locked_for("alice") == 0
    assert store.authenticate("alice", "clave-larga-1") == OPER


def test_el_exito_reinicia_el_contador(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    for _ in range(MAX_FALLOS - 1):
        store.authenticate("alice", "mala-mala-mala")
    assert store.authenticate("alice", "clave-larga-1") == OPER
    for _ in range(MAX_FALLOS - 1):
        store.authenticate("alice", "mala-mala-mala")
    assert store.locked_for("alice") == 0


def test_reset_de_clave_levanta_el_bloqueo(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    for _ in range(MAX_FALLOS):
        store.authenticate("alice", "mala-mala-mala")
    store.set_password("alice", "clave-nueva-22")
    assert store.authenticate("alice", "clave-nueva-22") == OPER


def test_archivo_danado_no_cae_en_modo_legado(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    store.path.write_text("{ esto no es json", encoding="utf-8")
    assert store.exists()  # sigue contando como multi-operador
    with pytest.raises(OperatorError, match="dañado"):
        store.list()
    with pytest.raises(OperatorError):
        store.authenticate("alice", "clave-larga-1")


def test_rol_desconocido_en_el_archivo_se_rechaza(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    data = json.loads(store.path.read_text(encoding="utf-8"))
    data["operators"]["alice"]["role"] = "superadmin"
    store.path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(OperatorError):
        store.get("alice")


def test_funciona_con_el_hash_real_de_auth(tmp_path: Path) -> None:
    s = OperatorStore(tmp_path / "ops.json")  # usa core.auth._hash / _verificar
    s.add("alice", "clave-larga-1", Role.OPERATOR)
    assert s.authenticate("alice", "clave-larga-1") == OPER
    assert s.authenticate("alice", "clave-larga-2") is None


# ── identificación al entrar ─────────────────────────────────────────────
def _ident(store: OperatorStore, *, interactive: bool, ids: list[str] | None = None,
           pws: list[str] | None = None, env: dict[str, str] | None = None) -> Principal | None:
    ids_, pws_ = iter(ids or []), iter(pws or [])
    return identificar(
        store, interactive=interactive, legacy_id="op-mariano",
        ask_id=lambda: next(ids_), ask_password=lambda: next(pws_),
        say=lambda m: None, env=env if env is not None else {})


def test_modo_legado_no_cambia_nada(store: OperatorStore) -> None:
    for interactive in (True, False):
        p = _ident(store, interactive=interactive)
        assert p == Principal("op-mariano", Role.ADMIN, legacy=True)


def test_login_interactivo(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    assert _ident(store, interactive=True, ids=[" Alice "], pws=["clave-larga-1"]) == OPER


def test_login_reintenta_y_luego_niega(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    ok = _ident(store, interactive=True, ids=["alice", "alice"], pws=["x", "clave-larga-1"])
    assert ok == OPER
    assert _ident(store, interactive=True, ids=["alice"] * 3, pws=["x"] * 3) is None


def test_login_con_operador_bloqueado(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    for _ in range(MAX_FALLOS):
        store.authenticate("alice", "mala-mala-mala")
    # Ni siquiera con la clave correcta entra mientras dure el bloqueo.
    assert _ident(store, interactive=True, ids=["alice"] * 3, pws=["clave-larga-1"] * 3) is None


def test_no_interactivo_usa_la_variable_de_entorno(store: OperatorStore) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    assert _ident(store, interactive=False, env={roles.ENV_OPERATOR: "alice"}) == OPER


@pytest.mark.parametrize("env", [{}, {roles.ENV_OPERATOR: "fantasma"}])
def test_no_interactivo_sin_operador_valido_es_observador(
        store: OperatorStore, env: dict[str, str]) -> None:
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    assert _ident(store, interactive=False, env=env) == ANONIMO


def test_no_interactivo_con_operador_desactivado_es_observador(store: OperatorStore) -> None:
    store.bootstrap("root", _hash("m"))
    store.add("alice", "clave-larga-1", Role.OPERATOR)
    store.set_disabled("alice", True)
    assert _ident(store, interactive=False, env={roles.ENV_OPERATOR: "alice"}) == ANONIMO


# ── aplicación en el SOC ─────────────────────────────────────────────────
def _soc(principal: Principal | None):
    ctl, consola, _ = _acceso(principal)
    cancelados: list[str] = []
    rt = types.SimpleNamespace(
        tarea_activa=lambda n: True,
        cancelar_tarea=lambda n: cancelados.append(n),
        activo=True)
    sent = types.SimpleNamespace(
        console=consola, log=types.SimpleNamespace(info=lambda *a, **k: None),
        requiere=ctl.requiere, operator_id="x")
    return SOCManager(sent, rt), cancelados, consola


@pytest.mark.parametrize("principal", [OPER, VIEW, None])
def test_soc_stop_denegado_sin_permiso(principal: Principal | None) -> None:
    mgr, cancelados, consola = _soc(principal)
    mgr.detener()
    assert cancelados == []
    assert "denegado" in consola.export_text().lower()


def test_soc_stop_permitido_a_admin() -> None:
    mgr, cancelados, _ = _soc(ADMIN)
    mgr.detener()
    assert cancelados == [SOCManager.NOMBRE_TAREA]


@pytest.mark.parametrize("principal", [OPER, VIEW])
def test_desbloquear_denegado_sin_permiso(principal: Principal, monkeypatch) -> None:
    mgr, _, consola = _soc(principal)

    def no_debe_tocarse(*a: Any, **k: Any) -> None:
        raise AssertionError("se tocó el firewall sin permiso")

    monkeypatch.setattr(SOCManager, "_firewall", no_debe_tocarse)
    mgr.desbloquear(["1.2.3.4"])
    assert "denegado" in consola.export_text().lower()


def test_observador_no_puede_iniciar_el_soc() -> None:
    mgr, _, consola = _soc(VIEW)
    mgr.iniciar(simular=True)
    assert "denegado" in consola.export_text().lower()


# ── aplicación en plugins ────────────────────────────────────────────────
@pytest.fixture
def entorno_plugins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    carpeta = tmp_path / "plugins"
    monkeypatch.setattr(ps, "_PLUGINS_PATH", carpeta)
    monkeypatch.setattr(ps, "_ARCHIVO_CONFIANZA", carpeta / ".confianza.json")
    monkeypatch.setattr(ps.sys.stdin, "isatty", lambda: True, raising=False)
    carpeta.mkdir()
    (carpeta / "p.py").write_text(
        "from core.PluginSystem import PluginBase\n"
        "class P(PluginBase):\n    NOMBRE='p'\n    COMANDOS=['pp']\n"
        "    def ejecutar(self, comando, args=None):\n        pass\n", encoding="utf-8")
    # Ya existe el archivo de confianza (vacío): p.py cuenta como nuevo, no heredado.
    (carpeta / ".confianza.json").write_text("{}", encoding="utf-8")

    def montar(principal: Principal | None, respuesta: str = "s"):
        ctl, consola, _ = _acceso(principal)
        preguntas: list[int] = []
        consola.input = lambda *a, **k: (preguntas.append(1), respuesta)[1]  # type: ignore[method-assign]
        sent = types.SimpleNamespace(
            console=consola, operator_id="x", puede=ctl.puede, requiere=ctl.requiere)
        return ps.GestorPlugins(sent), preguntas, consola

    return carpeta, montar


@pytest.mark.parametrize("principal", [OPER, VIEW, None])
def test_plugin_nuevo_sin_permiso_ni_se_pregunta(entorno_plugins, principal) -> None:
    _, montar = entorno_plugins
    g, preguntas, _ = montar(principal)
    g.cargar_todos()
    assert "p" not in g._plugins
    assert preguntas == []  # nada de prompt antes del login ni para no-admins


def test_plugin_nuevo_admin_puede_aprobar_interactivamente(entorno_plugins) -> None:
    _, montar = entorno_plugins
    g, preguntas, _ = montar(ADMIN)
    g.cargar_todos()
    assert "p" in g._plugins
    assert preguntas == [1]


@pytest.mark.parametrize("principal", [OPER, VIEW, None])
def test_confiar_y_revocar_denegados(entorno_plugins, principal) -> None:
    carpeta, montar = entorno_plugins
    g, _, consola = montar(principal)
    assert g.confiar("p.py") is False
    assert "denegado" in consola.export_text().lower()
    assert "p.py" not in json.loads((carpeta / ".confianza.json").read_text())
    assert g.revocar("p.py") is False


def test_confiar_permitido_a_admin(entorno_plugins) -> None:
    carpeta, montar = entorno_plugins
    g, _, _ = montar(ADMIN)
    assert g.confiar("p.py") is True
    assert "p.py" in json.loads((carpeta / ".confianza.json").read_text())


def test_plugin_ya_aprobado_carga_aunque_sea_observador(entorno_plugins) -> None:
    _, montar = entorno_plugins
    admin, _, _ = montar(ADMIN)
    admin.confiar("p.py")
    g, preguntas, _ = montar(VIEW)
    g.cargar_todos()
    assert "p" in g._plugins and preguntas == []


# ── comando `operador` ───────────────────────────────────────────────────
MASTER = "clave-maestra-1"


@pytest.fixture
def cmd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from core.auth import _hash
    ruta = tmp_path / "operators.json"
    monkeypatch.setattr(
        cs, "OperatorStore", lambda: OperatorStore(ruta, _hash_fast, _verify_fast))
    monkeypatch.setattr(cs.SistemaCommands, "_generar_llave", lambda self, op: llaves.append(op))
    llaves: list[str] = []
    master_hash = _hash(MASTER)

    def montar(principal: Principal | None, claves: list[str]):
        ctl, consola, _ = _acceso(principal)
        bitacora: list[str] = []
        sent = types.SimpleNamespace(
            console=consola, operator_id=principal.operator_id if principal else "-",
            acceso=ctl, requiere=ctl.requiere,
            log=types.SimpleNamespace(
                audit=lambda m, *a, **k: bitacora.append(m),
                warning=lambda m, *a, **k: bitacora.append(m)),
            auth=types.SimpleNamespace(hash_almacenado=lambda: master_hash))
        it = iter(claves)
        monkeypatch.setattr(cs.SistemaCommands, "_pedir_clave", staticmethod(lambda m: next(it)))
        return cs.SistemaCommands(sent), consola, ruta, bitacora

    return montar, llaves


def _hash_fast(p: str) -> str:
    return _hash(p)


def _verify_fast(p: str, h: str) -> bool:
    return _verify(p, h)


LEGACY_ADMIN = Principal("op-mariano", Role.ADMIN, legacy=True)


def test_primer_alta_activa_multioperador_y_conserva_al_admin(cmd) -> None:
    from core.auth import _hash as hash_real
    from core.auth import _verificar
    montar, llaves = cmd
    c, _, ruta, bitacora = montar(LEGACY_ADMIN, [MASTER, "clave-alice-1", "clave-alice-1"])
    c.operador(["add", "alice", "operador"])
    ops = {o["operator_id"]: o["role"] for o in OperatorStore(ruta, _hash, _verify).list()}
    assert ops == {"op-mariano": "admin", "alice": "operador"}
    assert llaves == ["alice"]
    assert any("alice" in m for m in bitacora)
    # El admin queda inscrito con su clave maestra de siempre (mismo hash).
    guardado = json.loads(ruta.read_text())["operators"]["op-mariano"]["hash"]
    assert _verificar(MASTER, guardado)
    assert hash_real  # (hash_real solo para importar el esquema real)


def test_alta_con_clave_maestra_incorrecta_no_crea_nada(cmd) -> None:
    montar, llaves = cmd
    c, consola, ruta, _ = montar(LEGACY_ADMIN, ["no-es-la-maestra"])
    c.operador(["add", "alice", "operador"])
    assert not ruta.exists() and llaves == []
    assert "incorrecta" in consola.export_text()


def test_alta_con_claves_que_no_coinciden(cmd) -> None:
    montar, _ = cmd
    c, consola, ruta, _ = montar(LEGACY_ADMIN, [MASTER, "clave-alice-1", "otra-distinta-9"])
    c.operador(["add", "alice", "operador"])
    assert not ruta.exists()
    assert "No coinciden" in consola.export_text()


@pytest.mark.parametrize("sub", [["add", "x", "admin"], ["rol", "a", "admin"],
                                 ["quitar", "a"], ["reset", "a"], ["desactivar", "a"]])
@pytest.mark.parametrize("principal", [OPER, VIEW])
def test_no_admin_no_gestiona_operadores(cmd, principal: Principal, sub: list[str]) -> None:
    montar, _ = cmd
    c, consola, ruta, _ = montar(principal, [])  # si pidiera claves, next() fallaría
    c.operador(sub)
    assert "denegado" in consola.export_text().lower()
    assert not ruta.exists()


def test_rol_desconocido(cmd) -> None:
    montar, _ = cmd
    c, consola, ruta, _ = montar(LEGACY_ADMIN, [])
    c.operador(["add", "alice", "superjefe"])
    assert "Rol desconocido" in consola.export_text() and not ruta.exists()


def test_cambiar_rol_y_no_quitarse_a_si_mismo(cmd, tmp_path: Path) -> None:
    montar, _ = cmd
    c, _, ruta, _ = montar(LEGACY_ADMIN, [MASTER, "clave-alice-1", "clave-alice-1"])
    c.operador(["add", "alice", "observador"])
    st = OperatorStore(ruta, _hash, _verify)
    # Tras el alta el admin es un operador registrado; su hash es el real de auth,
    # así que para esta prueba (que usa el verificador rápido) se reescribe.
    data = json.loads(ruta.read_text())
    data["operators"]["op-mariano"]["hash"] = _hash(MASTER)
    ruta.write_text(json.dumps(data))
    admin = Principal("op-mariano", Role.ADMIN)

    c2, _, _, _ = montar(admin, [MASTER])
    c2.operador(["rol", "alice", "operador"])
    assert st.get("alice").role is Role.OPERATOR

    c3, consola3, _, _ = montar(admin, [])
    c3.operador(["quitar", "op-mariano"])
    assert "No puedes quitarte" in consola3.export_text()


def test_lista_y_yo_son_libres_para_todos(cmd) -> None:
    montar, _ = cmd
    c, consola, _, _ = montar(VIEW, [])
    c.operador(["yo"])
    c.operador([])
    out = consola.export_text()
    assert "bob" in out and "observador" in out


# ── despachador de Main ──────────────────────────────────────────────────
def _despachar(principal: Principal | None, entrada: str, tmp_path: Path):
    try:
        import Main
    except Exception as e:  # pragma: no cover - dependencias del entorno
        pytest.skip(f"Main no importable aquí: {e}")
    ctl, consola, _ = _acceso(principal)
    llamadas: list[list[str]] = []
    auditoria: list[str] = []
    fake = types.SimpleNamespace(
        workspace=tmp_path, console=consola, operator_id="x",
        requiere=ctl.requiere,
        log=types.SimpleNamespace(
            audit=lambda m, *a, **k: auditoria.append(m), error=lambda *a, **k: None),
        _command_map={"soc": lambda a: llamadas.append(a)},
        plugins=None)
    resultado = Main.ApexSentinel._despachar(fake, entrada)
    return resultado, llamadas, consola, auditoria


@pytest.mark.parametrize("principal", [OPER, VIEW, None])
def test_despachador_bloquea_soc_stop(tmp_path: Path, principal) -> None:
    res, llamadas, consola, _ = _despachar(principal, "soc stop", tmp_path)
    assert res is True and llamadas == []
    assert "denegado" in consola.export_text().lower()


def test_despachador_deja_pasar_y_audita_al_admin(tmp_path: Path) -> None:
    _, llamadas, _, auditoria = _despachar(ADMIN, "soc desbloquear 1.2.3.4", tmp_path)
    assert llamadas == [["desbloquear", "1.2.3.4"]]
    assert any("ip.unblock" in m for m in auditoria)


def test_despachador_no_estorba_lo_libre(tmp_path: Path) -> None:
    _, llamadas, consola, auditoria = _despachar(VIEW, "soc status", tmp_path)
    assert llamadas == [["status"]] and auditoria == []
    assert "denegado" not in consola.export_text().lower()

