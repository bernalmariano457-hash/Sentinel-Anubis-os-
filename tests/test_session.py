from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from rich.markup import escape as _esc

from core import session as session_mod
from core.session import Session


class _FakeSentinel:
    def __init__(self):
        self.console = MagicMock()
        self.nombre = "ANUBIS"
        self.version = "2.5.0"
        self._cmd = MagicMock()
        self.log = MagicMock()
        self.auth = MagicMock()
        self.auth.solicitar_acceso.return_value = True
        self.gp = None
        self.checker = None
        self.stealth = None
        self.rf = None
        self.plugins = None
        self.bt = MagicMock()

    def _iface(self) -> str:
        return "wlan0"

    def _modulo_ok(self, nombre_attr: str) -> bool:
        return getattr(self, nombre_attr, None) is not None


def _gp_con_proyecto(nombre="OpTest"):
    gp = MagicMock()
    gp.proyecto_activo = MagicMock()
    gp.proyecto_activo.nombre = nombre
    return gp


@pytest.fixture
def sentinel():
    return _FakeSentinel()


@pytest.fixture
def sess(sentinel):
    return Session(sentinel)


@pytest.fixture(autouse=True)
def no_real_sleep(monkeypatch):
    monkeypatch.setattr(session_mod.time, "sleep", MagicMock())


class TestConsoleAndPromptStr:
    def test_console_returns_sentinel_console(self, sess, sentinel):
        assert sess._console() is sentinel.console

    def test_prompt_str_without_active_project(self, sess):
        assert "[" + "]" not in sess._prompt_str().replace("AnubisOS", "")
        assert "AnubisOS" in sess._prompt_str()

    def test_prompt_str_with_active_project_includes_name(self, sess, sentinel):
        sentinel.gp = _gp_con_proyecto("OpTest")
        assert "OpTest" in sess._prompt_str()

    def test_prompt_str_escapes_markup_in_project_name(self, sess, sentinel):
        sentinel.gp = _gp_con_proyecto("[red]malicioso[/red]")
        assert _esc("[red]malicioso[/red]") in sess._prompt_str()

    def test_prompt_str_no_project_when_gp_absent(self, sess, sentinel):
        sentinel.gp = None
        base = sess._prompt_str()
        sentinel.gp = _gp_con_proyecto("X")
        assert base != sess._prompt_str()


class TestBanner:
    def test_calls_mostrar_banner_without_project(self, sess, sentinel, monkeypatch):
        fake = MagicMock()
        monkeypatch.setattr("core.bootscreen.mostrar_banner", fake)
        sess._banner()
        fake.assert_called_once_with(
            sentinel.console, sentinel.nombre, sentinel.version, "wlan0", proyecto=None
        )

    def test_calls_mostrar_banner_with_project_name(self, sess, sentinel, monkeypatch):
        sentinel.gp = _gp_con_proyecto("OpTest")
        fake = MagicMock()
        monkeypatch.setattr("core.bootscreen.mostrar_banner", fake)
        sess._banner()
        _, kwargs = fake.call_args
        assert kwargs["proyecto"] == "OpTest"


class TestConstruirTabla:
    def test_contains_expected_core_commands(self, sess):
        tabla = sess._construir_tabla()
        for cmd in ("help", "?", "status", "clear", "cls", "logs", "scan", "wifi", "panic"):
            assert cmd in tabla

    def test_help_and_question_mark_call_mostrar_ayuda(self, sess, sentinel, monkeypatch):
        fake = MagicMock()
        monkeypatch.setattr("core.bootscreen.mostrar_ayuda", fake)
        tabla = sess._construir_tabla()
        tabla["help"]()
        tabla["?"]()
        assert fake.call_count == 2

    def test_hora_prints_formatted_time(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.time, "strftime", MagicMock(return_value="12:00:00"))
        tabla = sess._construir_tabla()
        tabla["hora"]()
        assert "12:00:00" in sentinel.console.print.call_args[0][0]

    def test_clear_and_cls_call_banner(self, sess, sentinel, monkeypatch):
        fake = MagicMock()
        monkeypatch.setattr("core.bootscreen.mostrar_banner", fake)
        tabla = sess._construir_tabla()
        tabla["clear"]()
        tabla["cls"]()
        assert fake.call_count == 2

    def test_logs_calls_mostrar_historial(self, sess, sentinel):
        tabla = sess._construir_tabla()
        tabla["logs"]()
        sentinel.log.mostrar_historial.assert_called_once()

    def test_falls_back_to_default_help_when_bootscreen_unavailable(
        self, sess, sentinel, monkeypatch
    ):
        monkeypatch.setitem(__import__("sys").modules, "core.bootscreen", None)
        tabla = sess._construir_tabla()
        tabla["help"]()
        assert "Sin ayuda" in sentinel.console.print.call_args[0][0]

    def test_btjumper_calls_iniciar_jumper_when_modulo_ok(self, sess, sentinel):
        tabla = sess._construir_tabla()
        tabla["btjumper"]()
        sentinel.bt.iniciar_jumper.assert_called_once()

    def test_btjumper_noop_when_modulo_not_ok(self, sess, sentinel):
        sentinel._modulo_ok = MagicMock(return_value=False)
        tabla = sess._construir_tabla()
        result = tabla["btjumper"]()
        assert result is None
        sentinel._modulo_ok.assert_called_once_with("bt")
        sentinel.bt.iniciar_jumper.assert_not_called()


class TestDespachar:
    def test_empty_input_returns_true_without_dispatch(self, sess, sentinel):
        assert sess.despachar("   ") is True
        sentinel._cmd.status.assert_not_called()

    def test_proyecto_command_delegates_with_args(self, sess, sentinel):
        assert sess.despachar("proyecto nuevo midemo") is True
        sentinel._cmd.proyecto.assert_called_once_with(["nuevo", "midemo"])

    def test_reporte_command_delegates(self, sess, sentinel):
        sess.despachar("reporte final")
        sentinel._cmd.reporte.assert_called_once_with(["final"])

    def test_job_and_jobs_aliases(self, sess, sentinel):
        sess.despachar("job list")
        sess.despachar("jobs list")
        assert sentinel._cmd.jobs.call_count == 2

    def test_plugin_and_plugins_aliases(self, sess, sentinel):
        sess.despachar("plugin list")
        sess.despachar("plugins list")
        assert sentinel._cmd.plugins.call_count == 2

    def test_locate_without_flag_calls_locate(self, sess, sentinel):
        sess.despachar("locate")
        sentinel._cmd.locate.assert_called_once()
        sentinel._cmd.locate_p.assert_not_called()

    def test_locate_with_p_flag_calls_locate_p(self, sess, sentinel):
        sess.despachar("locate -p")
        sentinel._cmd.locate_p.assert_called_once()
        sentinel._cmd.locate.assert_not_called()

    def test_known_tabla_command_executes_it(self, sess, sentinel):
        assert sess.despachar("status") is True
        sentinel._cmd.status.assert_called_once()

    def test_is_case_insensitive(self, sess, sentinel):
        sess.despachar("STATUS")
        sentinel._cmd.status.assert_called_once()

    def test_extra_args_are_not_forwarded_to_tabla_commands(self, sess, sentinel):
        sess.despachar("scan 10.0.0.1 fast")
        sentinel._cmd.scan.assert_called_once_with()

    def test_command_exception_is_caught_logged_and_returns_true(self, sess, sentinel):
        sentinel._cmd.status.side_effect = RuntimeError("boom")
        assert sess.despachar("status") is True
        sentinel.log.error.assert_called_once()
        printed = sentinel.console.print.call_args[0][0]
        assert "boom" in printed

    def test_unknown_command_delegates_to_matching_plugin(self, sess, sentinel):
        sentinel.plugins = MagicMock()
        sentinel.plugins.tiene_comando.return_value = True
        assert sess.despachar("comandoplugin arg1") is True
        sentinel.plugins.ejecutar_comando.assert_called_once_with("comandoplugin", ["arg1"])

    def test_unknown_command_without_plugins_returns_false(self, sess, sentinel):
        sentinel.plugins = None
        assert sess.despachar("comandoinventado") is False

    def test_unknown_command_plugin_without_match_returns_false(self, sess, sentinel):
        sentinel.plugins = MagicMock()
        sentinel.plugins.tiene_comando.return_value = False
        assert sess.despachar("comandoinventado") is False
        sentinel.plugins.ejecutar_comando.assert_not_called()


class TestEjecutar:
    def test_denied_access_returns_without_entering_loop(self, sess, sentinel, monkeypatch):
        sentinel.auth.solicitar_acceso.return_value = False
        ask = MagicMock()
        monkeypatch.setattr(session_mod.Prompt, "ask", ask)
        sess.ejecutar()
        ask.assert_not_called()
        sentinel.log.warning.assert_called_once()

    def test_calls_checker_when_present(self, sess, sentinel, monkeypatch):
        sentinel.checker = MagicMock()
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        sentinel.checker.verificar_dependencias.assert_called_once()

    def test_skips_checker_when_absent(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        assert sentinel.checker is None
        sentinel.log.verificar_y_limpiar.assert_called_once()
        sentinel.log.info.assert_any_call("Sistema iniciado correctamente.", "ApexSentinel")

    def test_calls_stealth_verificar_identidad_when_present(self, sess, sentinel, monkeypatch):
        sentinel.stealth = MagicMock()
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        sentinel.stealth.verificar_identidad.assert_called_once()

    def test_prints_green_rf_tag_when_hardware_available(self, sess, sentinel, monkeypatch):
        sentinel.rf = MagicMock(hw_nombre="RTL-SDR", hw_disponible=True)
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert any("[green]RTL-SDR" in p for p in printed)

    def test_prints_yellow_rf_tag_when_hardware_unavailable(self, sess, sentinel, monkeypatch):
        sentinel.rf = MagicMock(hw_nombre="MockSDR", hw_disponible=False)
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert any("[yellow]MockSDR" in p for p in printed)

    def test_skips_rf_tag_when_rf_absent(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert not any("[RF]" in p for p in printed)

    def test_prints_tip_when_no_active_project(self, sess, sentinel, monkeypatch):
        sentinel.gp = MagicMock(proyecto_activo=None)
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert any("proyecto nuevo" in p for p in printed)

    def test_skips_tip_when_project_active(self, sess, sentinel, monkeypatch):
        sentinel.gp = _gp_con_proyecto()
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert not any("proyecto nuevo" in p for p in printed)

    def test_empty_input_continues_loop(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["", "exit"]))
        sess.ejecutar()
        sentinel._cmd.status.assert_not_called()

    def test_exit_is_case_insensitive(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["EXIT"]))
        sess.ejecutar()
        sentinel.log.info.assert_called_with("Sesión cerrada por el operador.", "ApexSentinel")

    def test_exit_sleeps_half_second(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["exit"]))
        sess.ejecutar()
        session_mod.time.sleep.assert_called_once_with(0.5)

    def test_dispatches_recognized_command(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(session_mod.Prompt, "ask", MagicMock(side_effect=["status", "exit"]))
        sess.ejecutar()
        sentinel._cmd.status.assert_called_once()

    def test_unrecognized_command_prints_warning(self, sess, sentinel, monkeypatch):
        monkeypatch.setattr(
            session_mod.Prompt, "ask", MagicMock(side_effect=["comandoinventado", "exit"])
        )
        sess.ejecutar()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert any("no" in p and "reconocido" in p for p in printed)

    def test_eoferror_breaks_loop_cleanly(self, sess, sentinel, monkeypatch):
        ask = MagicMock(side_effect=EOFError())
        monkeypatch.setattr(session_mod.Prompt, "ask", ask)
        sess.ejecutar()
        ask.assert_called_once()
        sentinel.log.error.assert_not_called()
        sentinel.log.info.assert_called_once_with("Sistema iniciado correctamente.", "ApexSentinel")

    def test_outer_exception_is_caught_and_loop_continues(self, sess, sentinel, monkeypatch):
        sentinel._cmd.proyecto.side_effect = RuntimeError("fallo inesperado")
        monkeypatch.setattr(
            session_mod.Prompt, "ask", MagicMock(side_effect=["proyecto nuevo x", "status", "exit"])
        )
        sess.ejecutar()
        sentinel._cmd.status.assert_called_once()
        printed = [c.args[0] for c in sentinel.console.print.call_args_list]
        assert any("fallo inesperado" in p for p in printed)
