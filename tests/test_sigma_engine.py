from __future__ import annotations

import pytest

from core.sigma_engine import (
    SigmaConditionError,
    SigmaParseError,
    SigmaSchemaError,
    parsear_regla,
    parsear_reglas,
)

REGLA_CMD_EXE = """
title: Suspicious cmd.exe Execution
id: 11111111-1111-1111-1111-111111111111
status: experimental
description: Detecta ejecuciones de cmd.exe
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    EventID: 1
    Image: 'cmd.exe'
  condition: selection
level: medium
tags:
  - attack.execution
"""


class TestParseoBasico:
    def test_regla_valida_se_parsea(self):
        regla = parsear_regla(REGLA_CMD_EXE)
        assert regla.titulo == "Suspicious cmd.exe Execution"
        assert regla.nivel == "medium"
        assert regla.tags == ("attack.execution",)
        assert regla.logsource == {"category": "process_creation", "product": "windows"}

    def test_evento_coincidente_dispara_la_regla(self):
        regla = parsear_regla(REGLA_CMD_EXE)
        assert regla.evalua({"EventID": 1, "Image": "cmd.exe"}) is True

    def test_evento_no_coincidente_no_dispara(self):
        regla = parsear_regla(REGLA_CMD_EXE)
        assert regla.evalua({"EventID": 1, "Image": "powershell.exe"}) is False
        assert regla.evalua({"EventID": 2, "Image": "cmd.exe"}) is False


class TestYamlInvalido:
    def test_yaml_malformado_lanza_sigmaparseerror(self, caplog):
        with pytest.raises(SigmaParseError):
            parsear_regla("title: [esto no cierra")
        assert "YAML inválido" in caplog.text

    def test_raiz_no_es_mapeo_lanza_sigmaparseerror(self):
        with pytest.raises(SigmaParseError):
            parsear_regla("- una\n- lista\n- no un mapeo")


class TestEsquemaInvalido:
    def test_sin_title_lanza_sigmaschemaerror(self, caplog):
        regla_sin_title = """
logsource:
  category: process_creation
detection:
  selection:
    EventID: 1
  condition: selection
"""
        with pytest.raises(SigmaSchemaError):
            parsear_regla(regla_sin_title)
        assert "no cumple el esquema" in caplog.text

    def test_sin_condition_lanza_sigmaschemaerror(self):
        regla_sin_condition = """
title: Regla incompleta
logsource:
  category: process_creation
detection:
  selection:
    EventID: 1
"""
        with pytest.raises(SigmaSchemaError):
            parsear_regla(regla_sin_condition)

    def test_detection_vacia_lanza_sigmaschemaerror(self):
        regla = """
title: Regla vacía
logsource:
  category: process_creation
detection: {}
"""
        with pytest.raises(SigmaSchemaError):
            parsear_regla(regla)


class TestCondicion:
    def test_referencia_bloque_inexistente_lanza_sigmaconditionerror(self):
        regla = """
title: Condición rota
logsource:
  category: process_creation
detection:
  selection:
    EventID: 1
  condition: bloque_que_no_existe
"""
        with pytest.raises(SigmaConditionError):
            parsear_regla(regla)

    def test_sintaxis_no_soportada_lanza_sigmaconditionerror(self):
        regla = """
title: Sintaxis avanzada no soportada
logsource:
  category: process_creation
detection:
  selection:
    EventID: 1
  condition: 1 of selection*
"""
        with pytest.raises(SigmaConditionError):
            parsear_regla(regla)

    def test_and_or_not_se_evaluan_correctamente(self):
        regla = """
title: AND / OR / NOT
logsource:
  category: process_creation
detection:
  selection1:
    EventID: 1
  selection2:
    Image: 'cmd.exe'
  filtro:
    User: 'SYSTEM'
  condition: (selection1 and selection2) and not filtro
"""
        r = parsear_regla(regla)
        assert r.evalua({"EventID": 1, "Image": "cmd.exe", "User": "admin"}) is True
        assert r.evalua({"EventID": 1, "Image": "cmd.exe", "User": "SYSTEM"}) is False
        assert r.evalua({"EventID": 2, "Image": "cmd.exe", "User": "admin"}) is False

    def test_modificador_endswith(self):
        regla = """
title: Endswith
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
"""
        r = parsear_regla(regla)
        assert r.evalua({"Image": "C:\\Windows\\System32\\cmd.exe"}) is True
        assert r.evalua({"Image": "C:\\Windows\\System32\\notepad.exe"}) is False

    def test_lista_de_valores_es_or_implicito(self):
        regla = """
title: Lista de valores
logsource:
  category: process_creation
detection:
  selection:
    Image:
      - 'cmd.exe'
      - 'powershell.exe'
  condition: selection
"""
        r = parsear_regla(regla)
        assert r.evalua({"Image": "cmd.exe"}) is True
        assert r.evalua({"Image": "powershell.exe"}) is True
        assert r.evalua({"Image": "bash"}) is False

    def test_modificador_no_soportado_lanza_sigmaconditionerror(self):
        regla = """
title: Modificador inventado
logsource:
  category: process_creation
detection:
  selection:
    Image|nosoportado: 'cmd.exe'
  condition: selection
"""
        r = parsear_regla(regla)
        with pytest.raises(SigmaConditionError):
            r.evalua({"Image": "cmd.exe"})


class TestMultiplesReglas:
    def test_parsear_reglas_multidocumento(self):
        texto = (
            REGLA_CMD_EXE
            + "\n---\n"
            + REGLA_CMD_EXE.replace("Suspicious cmd.exe Execution", "Segunda regla")
        )
        reglas = parsear_reglas(texto)
        assert len(reglas) == 2
        assert {r.titulo for r in reglas} == {
            "Suspicious cmd.exe Execution",
            "Segunda regla",
        }
