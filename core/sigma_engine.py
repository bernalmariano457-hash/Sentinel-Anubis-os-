"""Motor de reglas Sigma: ingiere reglas en YAML (el estándar universal de
detección de amenazas), las valida estrictamente y las deja listas para
evaluarse en tiempo real contra los eventos que entrega IngestaSuricata
(core/tactical_soc.py) o cualquier otro dict de evento.

Decisión de diseño importante: la gramática de `condition` NO se evalúa con
``eval()``. Las reglas Sigma suelen venir de feeds públicos (SigmaHQ, etc.)
— una regla manipulada con una condición maliciosa no debe poder ejecutar
código dentro del motor SOC. En su lugar se tokeniza y se parsea un
subconjunto seguro de la gramática (identificadores, ``and``, ``or``,
``not``, paréntesis) a un árbol propio que solo sabe hacer lookups a los
bloques de ``detection``.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

logger = logging.getLogger("apex_sentinel_sigma")


# ───────────────────────── Excepciones ─────────────────────────────────


class SigmaError(Exception):
    """Error base del motor de reglas Sigma. Nunca se deja escapar una
    excepción de PyYAML o de pydantic sin envolver: todo error controlado
    de este módulo hereda de aquí."""


class SigmaParseError(SigmaError):
    """La regla no es YAML válido, o la raíz del documento no es un mapeo."""


class SigmaSchemaError(SigmaError):
    """La regla es YAML válido pero no cumple el esquema mínimo de Sigma."""


class SigmaConditionError(SigmaError):
    """La expresión de ``condition`` no se pudo interpretar, usa sintaxis no
    soportada, o referencia un bloque de ``detection`` inexistente."""


# ───────────────────────── Esquema (pydantic) ──────────────────────────


class SigmaLogSource(BaseModel):
    """``logsource`` tiene muchos campos posibles según el producto
    (category, product, service, definition...); se valida solo lo típico
    y se permite el resto para no romper reglas legítimas."""

    model_config = ConfigDict(extra="allow")

    category: str | None = None
    product: str | None = None
    service: str | None = None


class SigmaRuleModel(BaseModel):
    """Esquema mínimo de una regla Sigma. ``extra='allow'`` porque el
    estándar define muchos campos opcionales (references, falsepositives,
    author, date, etc.) que no afectan la evaluación y no vale la pena
    listar todos para aceptarlos."""

    model_config = ConfigDict(extra="allow")

    title: str = Field(min_length=1)
    id: str | None = None
    status: str | None = None
    description: str | None = None
    logsource: SigmaLogSource
    detection: dict[str, Any]
    level: str | None = None
    tags: list[str] = Field(default_factory=list)

    @field_validator("detection")
    @classmethod
    def _validar_detection(cls, v: dict[str, Any]) -> dict[str, Any]:
        if not v:
            raise ValueError("`detection` no puede estar vacío.")
        if "condition" not in v:
            raise ValueError("`detection` debe incluir la clave `condition`.")
        if not isinstance(v["condition"], str) or not v["condition"].strip():
            raise ValueError("`condition` debe ser una cadena de texto no vacía.")
        bloques = [k for k in v if k != "condition"]
        if not bloques:
            raise ValueError(
                "`detection` necesita al menos un bloque de selección "
                "además de `condition`."
            )
        for nombre in bloques:
            bloque = v[nombre]
            if not isinstance(bloque, (dict, list)):
                raise ValueError(
                    f"El bloque de detección '{nombre}' debe ser un mapeo "
                    "o una lista de mapeos."
                )
        return v


# ───────────────────── Parser de `condition` (sin eval) ────────────────

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z_][A-Za-z0-9_*]*")


class _CondAST:
    """Nodo base del árbol de la expresión `condition`."""


@dataclass(frozen=True)
class _Ident(_CondAST):
    nombre: str


@dataclass(frozen=True)
class _Not(_CondAST):
    hijo: _CondAST


@dataclass(frozen=True)
class _BinOp(_CondAST):
    op: str  # "and" | "or"
    izq: _CondAST
    der: _CondAST


def _tokenizar_condicion(condicion: str) -> list[str]:
    tokens = _TOKEN_RE.findall(condicion)
    reconstruido = "".join(tokens)
    original_sin_espacios = re.sub(r"\s+", "", condicion)
    if reconstruido != original_sin_espacios:
        raise SigmaConditionError(
            f"La condición usa sintaxis no soportada por este motor: '{condicion}'. "
            "Solo se admiten identificadores, 'and', 'or', 'not' y paréntesis "
            "(no '1 of them', 'all of selection*', etc.)."
        )
    return tokens


class _CondParser:
    """Recursive-descent:
    expr   := term (OR term)*
    term   := factor (AND factor)*
    factor := NOT factor | IDENT | '(' expr ')'
    """

    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0

    def parsear(self) -> _CondAST:
        nodo = self._expr()
        if self._pos != len(self._tokens):
            raise SigmaConditionError(
                f"Token inesperado en la condición: '{self._tokens[self._pos]}'."
            )
        return nodo

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consumir(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaConditionError("La condición termina de forma inesperada.")
        self._pos += 1
        return tok

    def _expr(self) -> _CondAST:
        nodo = self._term()
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consumir()
            nodo = _BinOp("or", nodo, self._term())
        return nodo

    def _term(self) -> _CondAST:
        nodo = self._factor()
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consumir()
            nodo = _BinOp("and", nodo, self._factor())
        return nodo

    def _factor(self) -> _CondAST:
        tok = self._peek()
        if tok is None:
            raise SigmaConditionError("La condición termina de forma inesperada.")
        if tok.lower() == "not":
            self._consumir()
            return _Not(self._factor())
        if tok == "(":
            self._consumir()
            nodo = self._expr()
            if self._peek() != ")":
                raise SigmaConditionError(
                    "Falta un paréntesis de cierre ')' en la condición."
                )
            self._consumir()
            return nodo
        if tok in ("and", "or", ")"):
            raise SigmaConditionError(f"Token inesperado en la condición: '{tok}'.")
        self._consumir()
        return _Ident(tok)


def _verificar_identificadores(nodo: _CondAST, bloques: dict[str, Any]) -> None:
    if isinstance(nodo, _Ident):
        if nodo.nombre not in bloques:
            raise SigmaConditionError(
                f"La condición referencia el bloque '{nodo.nombre}', que no "
                "existe en `detection`."
            )
    elif isinstance(nodo, _Not):
        _verificar_identificadores(nodo.hijo, bloques)
    elif isinstance(nodo, _BinOp):
        _verificar_identificadores(nodo.izq, bloques)
        _verificar_identificadores(nodo.der, bloques)


# ───────────────────── Evaluador de bloques `detection` ────────────────

_MODIFICADORES_SOPORTADOS = frozenset({"contains", "startswith", "endswith", "re"})


def _valor_coincide(
    valor_regla: Any, valor_evento: Any, modificador: str | None
) -> bool:
    if modificador is None:
        if isinstance(valor_regla, list):
            return valor_evento in valor_regla
        return bool(valor_evento == valor_regla)

    if valor_evento is None:
        return False
    texto_evento = str(valor_evento)
    candidatos = valor_regla if isinstance(valor_regla, list) else [valor_regla]

    if modificador == "contains":
        return any(str(c) in texto_evento for c in candidatos)
    if modificador == "startswith":
        return any(texto_evento.startswith(str(c)) for c in candidatos)
    if modificador == "endswith":
        return any(texto_evento.endswith(str(c)) for c in candidatos)
    if modificador == "re":
        return any(re.search(str(c), texto_evento) is not None for c in candidatos)
    raise SigmaConditionError(
        f"Modificador de campo no soportado: '{modificador}'."
    )  # pragma: no cover


def _evaluar_mapa(mapa: dict[str, Any], evento: dict[str, Any]) -> bool:
    """Todos los campos de un mismo mapeo se combinan con AND (semántica Sigma)."""
    for clave, valor_regla in mapa.items():
        campo, _, modificador = clave.partition("|")
        mod = modificador or None
        if mod is not None and mod not in _MODIFICADORES_SOPORTADOS:
            raise SigmaConditionError(
                f"Modificador de campo no soportado: '{mod}' (campo '{campo}')."
            )
        if not _valor_coincide(valor_regla, evento.get(campo), mod):
            return False
    return True


def _evaluar_bloque(bloque: dict[str, Any] | list[Any], evento: dict[str, Any]) -> bool:
    """Una lista de mapeos bajo un mismo bloque se combina con OR (semántica Sigma)."""
    if isinstance(bloque, dict):
        return _evaluar_mapa(bloque, evento)
    return any(_evaluar_mapa(item, evento) for item in bloque)


# ───────────────────────── API pública ─────────────────────────────────


@dataclass(frozen=True)
class SigmaRule:
    """Una regla Sigma ya parseada, validada y lista para evaluar."""

    titulo: str
    id: str | None
    nivel: str | None
    descripcion: str | None
    logsource: dict[str, Any]
    tags: tuple[str, ...]
    bloques_deteccion: dict[str, Any]
    arbol_condicion: _CondAST

    def evalua(self, evento: dict[str, Any]) -> bool:
        """Devuelve True si ``evento`` dispara esta regla."""
        return self._evaluar_nodo(self.arbol_condicion, evento)

    def _evaluar_nodo(self, nodo: _CondAST, evento: dict[str, Any]) -> bool:
        if isinstance(nodo, _Ident):
            return _evaluar_bloque(self.bloques_deteccion[nodo.nombre], evento)
        if isinstance(nodo, _Not):
            return not self._evaluar_nodo(nodo.hijo, evento)
        if isinstance(nodo, _BinOp):
            izq = self._evaluar_nodo(nodo.izq, evento)
            if nodo.op == "and":
                return izq and self._evaluar_nodo(nodo.der, evento)
            return izq or self._evaluar_nodo(nodo.der, evento)
        raise SigmaConditionError("Nodo de condición desconocido.")  # pragma: no cover


def parsear_regla(texto_yaml: str) -> SigmaRule:
    """Parsea y valida una regla Sigma en YAML.

    Lanza:
        SigmaParseError     — YAML inválido o la raíz no es un mapeo.
        SigmaSchemaError    — no cumple el esquema mínimo de Sigma.
        SigmaConditionError — `condition` no se puede interpretar, o
                              referencia un bloque inexistente.
    Nunca deja pasar una excepción sin envolver ni deja caer el proceso.
    """
    try:
        bruto = yaml.safe_load(texto_yaml)
    except yaml.YAMLError as exc:
        logger.error("Regla Sigma con YAML inválido: %s", exc)
        raise SigmaParseError(f"YAML inválido: {exc}") from exc

    if not isinstance(bruto, dict):
        logger.error("Regla Sigma: la raíz del documento no es un mapeo YAML.")
        raise SigmaParseError("La raíz de una regla Sigma debe ser un mapeo YAML.")

    try:
        modelo = SigmaRuleModel.model_validate(bruto)
    except ValidationError as exc:
        logger.error(
            "Regla Sigma '%s' no cumple el esquema: %s",
            bruto.get("title", "<sin título>"),
            exc,
        )
        raise SigmaSchemaError(f"Regla Sigma inválida: {exc}") from exc

    deteccion = dict(modelo.detection)
    condicion_texto = deteccion.pop("condition")
    bloques = deteccion

    try:
        tokens = _tokenizar_condicion(condicion_texto)
        arbol = _CondParser(tokens).parsear()
        _verificar_identificadores(arbol, bloques)
    except SigmaConditionError as exc:
        logger.error("Regla Sigma '%s': %s", modelo.title, exc)
        raise

    return SigmaRule(
        titulo=modelo.title,
        id=modelo.id,
        nivel=modelo.level,
        descripcion=modelo.description,
        logsource=modelo.logsource.model_dump(exclude_none=True),
        tags=tuple(modelo.tags),
        bloques_deteccion=bloques,
        arbol_condicion=arbol,
    )


def parsear_reglas(texto_yaml: str) -> list[SigmaRule]:
    """Como ``parsear_regla``, pero para un archivo con varios documentos
    YAML separados por ``---`` (común en repos de reglas Sigma)."""
    try:
        documentos = list(yaml.safe_load_all(texto_yaml))
    except yaml.YAMLError as exc:
        logger.error("Archivo de reglas Sigma con YAML inválido: %s", exc)
        raise SigmaParseError(f"YAML inválido: {exc}") from exc
    return [parsear_regla(yaml.safe_dump(doc)) for doc in documentos if doc]


def cargar_regla_desde_archivo(ruta: str | Path) -> SigmaRule:
    archivo = Path(ruta)
    try:
        texto = archivo.read_text(encoding="utf-8")
    except OSError as exc:
        logger.error("No se pudo leer el archivo de regla Sigma %s: %s", archivo, exc)
        raise SigmaParseError(f"No se pudo leer {archivo}: {exc}") from exc
    return parsear_regla(texto)
