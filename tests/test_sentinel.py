from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock, patch

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


@pytest.fixture
def console():
    from rich.console import Console

    return Console(quiet=True)


@pytest.fixture
def mock_log():
    log = MagicMock()
    log.info = MagicMock()
    log.warning = MagicMock()
    log.error = MagicMock()
    log.success = MagicMock()
    log.audit = MagicMock()
    return log


@pytest.fixture
def tmp_dir(tmp_path):
    return tmp_path


class TestValidador:

    def setup_method(self):
        from core.validators import Validador

        self.V = Validador

    # IPs
    def test_ip_valida_v4(self):
        assert self.V.es_ip("192.168.1.1")

    def test_ip_valida_v6(self):
        assert self.V.es_ip("::1")

    def test_ip_invalida_texto(self):
        assert not self.V.es_ip("no-es-ip")

    def test_ip_invalida_rango(self):
        assert not self.V.es_ip("999.999.999.999")

    def test_ip_vacia(self):
        assert not self.V.es_ip("")

    def test_cidr_valido(self):
        assert self.V.es_rango_cidr("192.168.0.0/24")

    def test_cidr_host_valido(self):
        assert self.V.es_rango_cidr("10.0.0.1/32")

    def test_cidr_invalido(self):
        assert not self.V.es_rango_cidr("300.0.0.0/24")

    def test_cidr_sin_mascara(self):
        assert self.V.es_rango_cidr("192.168.1.1")

    def test_mac_valida(self):
        assert self.V.es_mac("AA:BB:CC:DD:EE:FF")

    def test_mac_minusculas(self):
        assert self.V.es_mac("aa:bb:cc:dd:ee:ff")

    def test_mac_invalida_corta(self):
        assert not self.V.es_mac("AA:BB:CC")

    def test_mac_invalida_guion(self):
        assert not self.V.es_mac("AA-BB-CC-DD-EE-FF")

    def test_mac_vacia(self):
        assert not self.V.es_mac("")

    def test_url_http(self):
        assert self.V.es_url("http://ejemplo.com")

    def test_url_https_con_path(self):
        assert self.V.es_url("https://target.com/login?id=1")

    def test_url_sin_protocolo(self):
        assert not self.V.es_url("ejemplo.com")

    def test_url_ftp_invalida(self):
        assert not self.V.es_url("ftp://ejemplo.com")

    def test_url_vacia(self):
        assert not self.V.es_url("")

    def test_frecuencia_valida(self):
        assert self.V.es_frecuencia("433.92")

    def test_frecuencia_limite_inferior(self):
        assert self.V.es_frecuencia("1.0")

    def test_frecuencia_limite_superior(self):
        assert self.V.es_frecuencia("6000.0")

    def test_frecuencia_fuera_rango_bajo(self):
        assert not self.V.es_frecuencia("0.5")

    def test_frecuencia_fuera_rango_alto(self):
        assert not self.V.es_frecuencia("9999.0")

    def test_frecuencia_texto(self):
        assert not self.V.es_frecuencia("abc")

    def test_frecuencia_vacia(self):
        assert not self.V.es_frecuencia("")


class TestGestorAuth:

    @pytest.fixture
    def auth(self, console, mock_log):
        from core.auth import GestorAuth

        config = {
            "sistema": {"nombre": "Test", "version": "1.0", "primer_arranque": False}
        }
        return GestorAuth(config, console, mock_log)

    def test_hash_genera_string(self, auth):
        h = auth.generar_hash("clave123")
        assert isinstance(h, str)
        assert len(h) > 0

    def test_hash_distinto_cada_vez(self, auth):
        h1 = auth.generar_hash("misma_clave")
        h2 = auth.generar_hash("misma_clave")
        assert h1 != h2

    def test_verificar_legacy_sha256(self, auth):
        from core.auth import _verificar

        pwd = "testpass"
        hash_legacy = hashlib.sha256(pwd.encode()).hexdigest()
        assert len(hash_legacy) == 64
        assert _verificar(pwd, hash_legacy)

    def test_verificar_legacy_sha256_incorrecto(self, auth):
        from core.auth import _verificar

        hash_legacy = hashlib.sha256(b"correcto").hexdigest()
        assert not _verificar("incorrecto", hash_legacy)

    def test_verificar_sha256_con_salt(self, auth):
        import os as _os

        from core.auth import _verificar

        pwd = "clave_test"
        salt = _os.urandom(16).hex()
        h = hashlib.sha256((salt + pwd).encode()).hexdigest()
        almacenado = f"sha256s:{salt}:{h}"
        assert _verificar(pwd, almacenado)

    def test_verificar_sha256_con_salt_incorrecto(self, auth):
        import os as _os

        from core.auth import _verificar

        salt = _os.urandom(16).hex()
        h = hashlib.sha256((salt + "correcto").encode()).hexdigest()
        almacenado = f"sha256s:{salt}:{h}"
        assert not _verificar("incorrecto", almacenado)

    def test_hash_y_verificar_correcto(self, auth):
        from core.auth import _verificar

        pwd = "MiClave@Segura123"
        h = auth.generar_hash(pwd)
        assert _verificar(pwd, h)

    def test_hash_y_verificar_incorrecto(self, auth):
        from core.auth import _verificar

        h = auth.generar_hash("la_buena")
        assert not _verificar("la_mala", h)

    @staticmethod
    def _aislar_archivos_credenciales(tmp_path: Path, monkeypatch) -> None:

        monkeypatch.setattr("core.auth._CREDS_FILE", tmp_path / ".credentials")
        monkeypatch.setattr("core.auth._LOCKOUT_FILE", tmp_path / ".lockout")
        monkeypatch.setenv("SENTINEL_AUTH_MODE", "interactive")

    def test_solicitar_acceso_correcto(self, console, mock_log, tmp_path, monkeypatch):
        import hashlib

        from core.auth import GestorAuth

        self._aislar_archivos_credenciales(tmp_path, monkeypatch)
        pwd = "acceso123"
        salt = "deadbeef"
        h_str = hashlib.sha256((salt + pwd).encode()).hexdigest()
        config = {
            "sistema": {
                "password_hash": f"sha256s:{salt}:{h_str}",
                "primer_arranque": False,
            }
        }
        auth = GestorAuth(config, console, mock_log)
        with patch("core.auth.Prompt.ask", return_value=pwd):
            resultado = auth.solicitar_acceso()
        assert resultado is True

    def test_solicitar_acceso_agota_intentos(
        self, console, mock_log, tmp_path, monkeypatch
    ):
        import hashlib

        from core.auth import GestorAuth

        self._aislar_archivos_credenciales(tmp_path, monkeypatch)
        salt = "cafebabe"
        h_str = hashlib.sha256((salt + "correcta").encode()).hexdigest()
        config = {
            "sistema": {
                "password_hash": f"sha256s:{salt}:{h_str}",
                "primer_arranque": False,
            }
        }
        auth = GestorAuth(config, console, mock_log)
        with patch("core.auth.Prompt.ask", return_value="incorrecta"):
            resultado = auth.solicitar_acceso()
        assert resultado is False


class TestLogSistema:

    @pytest.fixture
    def log(self, console, tmp_dir, monkeypatch):
        monkeypatch.chdir(tmp_dir)
        from core.log_sistema import LogSistema

        return LogSistema(console, base_dir=tmp_dir / "data")

    def test_info_no_lanza(self, log):
        log.info("mensaje de prueba", "TestModulo")

    def test_warning_no_lanza(self, log):
        log.warning("advertencia", "TestModulo")

    def test_error_no_lanza(self, log):
        log.error("error de prueba", "TestModulo")

    def test_audit_no_lanza(self, log):
        log.audit("evento auditado", "TestModulo")

    def test_entradas_se_acumulan(self, log):
        inicial = len(log._entradas)
        log.info("msg1", "M")
        log.info("msg2", "M")
        assert len(log._entradas) == inicial + 2

    def test_estructura_entrada(self, log):
        log.info("test", "ModX")
        entrada = log._entradas[-1]
        assert "timestamp" in entrada
        assert "nivel" in entrada
        assert "modulo" in entrada
        assert "mensaje" in entrada
        assert entrada["nivel"] == "INFO"
        assert entrada["modulo"] == "ModX"
        assert entrada["mensaje"] == "test"

    def test_historial_json_se_crea(self, log, tmp_dir):
        log.info("persistencia", "Test")
        log.cerrar()
        ruta = tmp_dir / "data" / "logs" / "historial.json"
        assert ruta.exists()

    def test_historial_json_es_valido(self, log, tmp_dir):
        log.info("json check", "Test")
        log.cerrar()
        ruta = tmp_dir / "data" / "logs" / "historial.json"
        data = json.loads(ruta.read_text())
        assert isinstance(data, list)
        assert len(data) >= 1

    def test_verificar_y_limpiar(self, log):
        for i in range(600):
            log._entradas.append(
                {"timestamp": "", "nivel": "INFO", "modulo": "T", "mensaje": str(i)}
            )
        log.verificar_y_limpiar(max_entradas=500)
        assert len(log._entradas) <= 500

    def test_mostrar_historial_vacio(self, log):
        log._entradas.clear()
        log.mostrar_historial()


class TestColaTareas:

    @pytest.fixture
    def cola(self):
        from core.ColaTareas import ColaTareas

        return ColaTareas()

    def test_agregar_tarea_retorna_id(self, cola):
        tarea = cola.agregar("prueba", lambda: None)
        assert tarea is not None
        assert len(tarea.id) > 0

    def test_tarea_se_ejecuta(self, cola):
        resultado = []
        cola.agregar("tarea_exec", lambda: resultado.append(1))
        time.sleep(0.3)
        assert resultado == [1]

    def test_tarea_con_error_marca_estado(self, cola):
        def lanza():
            raise ValueError("error intencional")

        tid = cola.agregar("tarea_error", lanza).id
        time.sleep(0.3)
        from core.ColaTareas import EstadoTarea

        tarea = cola._tareas.get(tid)
        assert tarea is not None
        assert tarea.estado == EstadoTarea.ERROR

    def test_limpiar_completadas(self, cola):
        cola.agregar("t1", lambda: None)
        cola.agregar("t2", lambda: None)
        time.sleep(0.3)
        cola.limpiar_completadas()
        from core.ColaTareas import EstadoTarea

        for t in cola._tareas.values():
            assert t.estado != EstadoTarea.COMPLETADA

    def test_listar_no_lanza(self, cola):
        cola.agregar("listar_test", lambda: None)
        time.sleep(0.1)
        cola.listar()

    def test_resultado_tarea_exitosa(self, cola):
        tid = cola.agregar("retorna_42", lambda: 42).id
        time.sleep(0.3)
        tarea = cola._tareas.get(tid)
        assert tarea.resultado == 42

    def test_multiples_tareas_paralelas(self, cola):
        resultados = []
        lock = threading.Lock()

        def trabajo(n):
            time.sleep(0.05)
            with lock:
                resultados.append(n)

        for i in range(5):
            cola.agregar(f"paralela_{i}", trabajo, args=(i,))
        time.sleep(0.5)
        assert len(resultados) == 5


class TestGestorProyectos:

    @pytest.fixture
    def gp(self, tmp_dir, monkeypatch):
        monkeypatch.chdir(tmp_dir)
        import core.GestorProyectos as gp_mod

        monkeypatch.setattr(gp_mod, "_PROYECTOS_BASE", tmp_dir / "data" / "proyectos")
        from core.GestorProyectos import GestorProyectos

        return GestorProyectos()

    @pytest.fixture
    def proyecto_activo(self, gp):
        from core.GestorProyectos import Proyecto

        p = Proyecto("TestOp", "Objetivo de prueba", "192.168.1.0/24", "red-interna")
        gp.proyecto_activo = p
        os.makedirs(p.ruta / "evidence", exist_ok=True)
        gp._guardar(p)
        return p

    def test_crear_proyecto_objeto(self, tmp_dir):
        from core.GestorProyectos import Proyecto

        p = Proyecto("Op1", "Objetivo", "10.0.0.0/8", "web")
        assert p.nombre == "Op1"
        assert p.objetivo == "Objetivo"
        assert p.scope == "10.0.0.0/8"
        assert p.estado == "activo"
        assert isinstance(p.evidencias, list)
        assert isinstance(p.hallazgos, list)

    def test_proyecto_to_dict(self, tmp_dir):
        from core.GestorProyectos import Proyecto

        p = Proyecto("TestDict", "Obj", "10.0.0.0/8")
        d = p.to_dict()
        for campo in [
            "id",
            "nombre",
            "objetivo",
            "scope",
            "estado",
            "evidencias",
            "hallazgos",
            "creado",
        ]:
            assert campo in d

    def test_proyecto_from_dict_roundtrip(self):
        from core.GestorProyectos import Proyecto

        p = Proyecto("RoundTrip", "Objetivo", "192.168.0.0/16", "forense")
        d = p.to_dict()
        p2 = Proyecto.from_dict(d)
        assert p2.nombre == p.nombre
        assert p2.objetivo == p.objetivo
        assert p2.scope == p.scope
        assert p2.tipo == p.tipo

    def test_registrar_evidencia(self, gp, proyecto_activo):
        gp.registrar_evidencia(
            "arp_scan", "Scan de red local", {"hosts": 5, "rango": "192.168.1.0/24"}
        )
        assert len(proyecto_activo.evidencias) == 1
        ev = proyecto_activo.evidencias[0]
        assert ev["tipo"] == "arp_scan"
        assert ev["descripcion"] == "Scan de red local"
        assert "timestamp" in ev

    def test_registrar_hallazgo(self, gp, proyecto_activo):
        gp.registrar_hallazgo(
            "ALTO",
            "Puerto 22 abierto",
            "SSH en servidor de producción",
            "Cambiar puerto o restringir acceso.",
        )
        assert len(proyecto_activo.hallazgos) == 1
        h = proyecto_activo.hallazgos[0]
        assert h["severidad"] == "ALTO"
        assert h["titulo"] == "Puerto 22 abierto"

    def test_guardar_y_cargar_proyecto(self, gp, proyecto_activo, tmp_dir):
        gp.registrar_evidencia("test", "evidencia", {})
        gp._guardar(gp.proyecto_activo)

        from core.GestorProyectos import GestorProyectos

        gp2 = GestorProyectos()

        proyectos = gp2._cargar_todos()
        nombres = [p.nombre for p in proyectos]
        assert "TestOp" in nombres

    def test_sin_proyecto_activo_registrar_evidencia(self, gp):
        gp.proyecto_activo = None
        gp.registrar_evidencia("test", "sin proyecto activo", {})

    def test_multiples_evidencias(self, gp, proyecto_activo):
        for i in range(5):
            gp.registrar_evidencia(f"tipo_{i}", f"evidencia {i}", {"n": i})
        assert len(proyecto_activo.evidencias) == 5


class TestPluginSystem:

    @pytest.fixture
    def sentinel_mock(self, console):
        s = MagicMock()
        s.console = console
        s.operator_id = "test-operator"
        return s

    @pytest.fixture
    def gestor(self, sentinel_mock, tmp_dir, monkeypatch):
        monkeypatch.chdir(tmp_dir)
        import core.PluginSystem as ps_mod

        monkeypatch.setattr(ps_mod, "_PLUGINS_PATH", tmp_dir / "plugins")
        monkeypatch.setattr(
            ps_mod, "_ARCHIVO_CONFIANZA", tmp_dir / "plugins" / ".confianza.json"
        )
        from core.PluginSystem import GestorPlugins

        return GestorPlugins(sentinel_mock)

    @pytest.fixture
    def plugin_archivo(self, tmp_dir, monkeypatch):
        import core.PluginSystem as ps_mod

        plugins_dir = tmp_dir / "plugins"
        plugins_dir.mkdir(exist_ok=True)
        monkeypatch.setattr(ps_mod, "_PLUGINS_PATH", plugins_dir)
        monkeypatch.setattr(
            ps_mod, "_ARCHIVO_CONFIANZA", plugins_dir / ".confianza.json"
        )

        contenido = """
from core.PluginSystem import PluginBase

class PluginTest(PluginBase):
    NOMBRE = "plugin_test"
    VERSION = "1.0"
    DESCRIPCION = "Plugin de prueba para tests"
    AUTOR = "TestSuite"
    COMANDOS = ["test_cmd", "test_cmd2"]

    def ejecutar(self, comando, args=None):
        return f"ejecutado:{comando}"
"""
        archivo = plugins_dir / "plugin_test.py"
        archivo.write_text(contenido)
        return archivo

    def test_gestor_crea_directorio(self, gestor, tmp_dir):
        assert (tmp_dir / "plugins").exists()

    def test_plugin_base_ayuda(self, sentinel_mock):
        from core.PluginSystem import PluginBase

        class MiPlugin(PluginBase):
            NOMBRE = "mi_plugin"
            VERSION = "2.0"
            DESCRIPCION = "Plugin de prueba"
            AUTOR = "AutorTest"
            COMANDOS: ClassVar[list[str]] = ["cmd1"]

            def ejecutar(self, comando, args=None):
                pass

        p = MiPlugin(sentinel_mock)
        ayuda = p.ayuda()
        assert "mi_plugin" in ayuda
        assert "2.0" in ayuda
        assert "AutorTest" in ayuda
        assert "cmd1" in ayuda

    def test_plugin_base_sin_ejecutar_lanza(self, sentinel_mock):
        from core.PluginSystem import PluginBase

        class PluginIncompleto(PluginBase):
            NOMBRE = "incompleto"
            COMANDOS: ClassVar[list[str]] = []

        p = PluginIncompleto(sentinel_mock)
        with pytest.raises(NotImplementedError):
            p.ejecutar("cmd")

    def test_cargar_plugin_valido(
        self, gestor, plugin_archivo, sentinel_mock, monkeypatch
    ):
        import core.PluginSystem as ps_mod

        monkeypatch.setattr(ps_mod, "_PLUGINS_PATH", plugin_archivo.parent)

        gestor.confiar(plugin_archivo.name)
        gestor.cargar_todos()
        assert "plugin_test" in gestor._plugins

    def test_tiene_comando(self, gestor, plugin_archivo, sentinel_mock, monkeypatch):
        import core.PluginSystem as ps_mod

        monkeypatch.setattr(ps_mod, "_PLUGINS_PATH", plugin_archivo.parent)
        gestor.confiar(plugin_archivo.name)
        gestor.cargar_todos()
        assert gestor.tiene_comando("test_cmd")
        assert not gestor.tiene_comando("comando_inexistente")

    def test_ejecutar_comando(self, gestor, plugin_archivo, sentinel_mock, monkeypatch):
        import core.PluginSystem as ps_mod

        monkeypatch.setattr(ps_mod, "_PLUGINS_PATH", plugin_archivo.parent)
        gestor.confiar(plugin_archivo.name)
        gestor.cargar_todos()
        gestor.ejecutar_comando("test_cmd", [])

    def test_listar_no_lanza(self, gestor):
        gestor.listar()


class TestSecurityModule:

    @pytest.fixture
    def security(self, tmp_dir, monkeypatch):
        monkeypatch.chdir(tmp_dir)
        monkeypatch.setattr("core.Security._KEY_DIR", tmp_dir)
        monkeypatch.setattr("core.Security._KEY_FILE", tmp_dir / "anubis_master.key")
        monkeypatch.setattr("core.Security._BACKUP_DIR", tmp_dir / "key_backups")
        sentinel = MagicMock()
        from core.Security import SecurityModule

        return SecurityModule(sentinel)

    def test_llave_se_crea(self, security, tmp_dir):
        assert (tmp_dir / "anubis_master.key").exists()

    def test_encriptar_archivo(self, security, tmp_dir):
        archivo = tmp_dir / "secreto.txt"
        archivo.write_text("contenido secreto")
        original = archivo.read_bytes()

        resultado = security.encriptar_archivo(str(archivo))
        assert resultado is True
        assert archivo.read_bytes() != original

    def test_encriptar_y_desencriptar(self, security, tmp_dir):
        archivo = tmp_dir / "ida_y_vuelta.txt"
        texto_original = "Apex Sentinel 2.2 — datos sensibles"
        archivo.write_text(texto_original)

        security.encriptar_archivo(str(archivo))
        security.desencriptar_archivo(str(archivo))

        assert archivo.read_text() == texto_original

    def test_encriptar_archivo_inexistente(self, security):
        resultado = security.encriptar_archivo("/ruta/que/no/existe.txt")
        assert resultado is False

    def test_desencriptar_datos_invalidos(self, security, tmp_dir):
        archivo = tmp_dir / "invalido.bin"
        archivo.write_bytes(b"esto no es fernet")
        resultado = security.desencriptar_archivo(str(archivo))
        assert resultado is False

    def test_encriptar_archivo_binario(self, security, tmp_dir):
        archivo = tmp_dir / "binario.bin"
        datos = bytes(range(256))
        archivo.write_bytes(datos)

        security.encriptar_archivo(str(archivo))
        security.desencriptar_archivo(str(archivo))

        assert archivo.read_bytes() == datos


class TestCVEMatcher:
    @pytest.fixture
    def cve(self, console):
        sentinel = MagicMock()
        sentinel.console = console
        sentinel.gp = None
        from modules.osint.CVEMatcher import CVEMatcher

        return CVEMatcher(sentinel)

    def test_instancia_correcta(self, cve):
        from modules.osint.CVEMatcher import CVEMatcher

        assert isinstance(cve, CVEMatcher)

    def test_severidad_colores_definidos(self):
        from modules.osint.CVEMatcher import SEVERITY_STYLE

        for nivel in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]:
            assert nivel in SEVERITY_STYLE

    def test_severidad_emojis_definidos(self):
        from modules.osint.CVEMatcher import SEVERITY_BADGE

        for nivel in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]:
            assert nivel in SEVERITY_BADGE

    def test_analizar_resultado_scan_vacio(self, cve):
        resultado = cve.analyze_scan_results([])
        assert resultado == {}

    def test_analizar_resultado_scan_mock(self, cve):
        respuesta_mock = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2023-12345",
                        "descriptions": [
                            {"lang": "en", "value": "Test vulnerability description"}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                    }
                                }
                            ]
                        },
                    }
                }
            ],
            "totalResults": 1,
        }
        with patch("requests.Session.get") as mock_get:
            mock_get.return_value.status_code = 200
            mock_get.return_value.json.return_value = respuesta_mock
            # No debe lanzar
            cve.analyze_scan_results([{"nombre": "OpenSSH", "version": "7.4"}])


class TestRFModuleIntegrado:
    @pytest.fixture
    def sentinel_mock(self, console, mock_log):
        s = MagicMock()
        s.console = console
        s.log = mock_log
        s.gp = None
        return s

    @pytest.fixture
    def rf(self, sentinel_mock, tmp_dir, monkeypatch):
        monkeypatch.chdir(tmp_dir)
        from modules.rf.rf_module import RFModuleIntegrado

        return RFModuleIntegrado(sentinel_mock)

    def test_instancia_sin_hardware(self, rf):
        from modules.rf.rf_module import RFModuleIntegrado

        assert isinstance(rf, RFModuleIntegrado)

    def test_identificar_banda_fm(self, rf):

        from modules.rf.bands import identify_band

        banda = identify_band(100.0)
        if banda:
            assert "FM" in banda["nombre"] or "Radio" in banda["nombre"]

    def test_identificar_banda_desconocida(self, rf):
        from modules.rf.bands import identify_band

        banda = identify_band(9999.0)
        assert banda is None

    def test_enriquecer_picos(self, rf):

        from modules.rf.bands import identify_band

        picos = [
            {
                "freq_mhz": 100.0,
                "potencia": -60.0,
                "snr_db": 15.0,
                "bw_khz": 200.0,
                "piso_dbm": -75.0,
            }
        ]
        enriquecidos = [{**p, "banda": identify_band(p["freq_mhz"])} for p in picos]
        assert "banda" in enriquecidos[0]

    def test_estado_no_lanza(self, rf):
        rf.estado()

    def test_cerrar_no_lanza(self, rf):
        rf.cerrar()

    def test_escanear_sin_hardware_no_lanza(self, rf):

        rf.escanear_frecuencia(433.92, duracion=1)

    def test_barrido_sin_hardware_no_lanza(self, rf):

        rf.barrido_espectro(100.0, 100.4, 0.2)

    def test_db_consultar_sin_db_no_lanza(self, rf):
        rf._db = None
        rf.db_consultar()

    def test_db_estadisticas_sin_db_no_lanza(self, rf):
        rf._db = None
        rf.db_estadisticas()


@pytest.fixture
def hardware_required(request):
    if not request.config.getoption("--hardware"):
        pytest.skip("Requiere --hardware y un SDR conectado (RTL-SDR / HackRF)")


class TestRealHardware:

    def test_conectar_rtlsdr(self, hardware_required):
        from modules.rf.RFScanner import RFScanner

        sentinel = MagicMock()
        rf = RFScanner(sentinel)
        assert rf.sdr is not None, "No se pudo conectar al RTL-SDR"
        rf.cerrar()

    def test_captura_muestras_reales(self, hardware_required):
        import numpy as np

        from modules.rf.RFScanner import RFScanner

        sentinel = MagicMock()
        rf = RFScanner(sentinel)
        muestras = rf._capturar(100e6)
        assert muestras is not None
        assert len(muestras) > 0
        assert np.all(np.isfinite(muestras))
        rf.cerrar()

    def test_scan_fm_real(self, hardware_required):
        from modules.rf.RFScanner import RFScanner

        sentinel = MagicMock()
        rf = RFScanner(sentinel)
        # Escaneo de 2 segundos en FM
        rf.escanear_frecuencia(100.0, duracion=2)
        rf.cerrar()


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-q"])
