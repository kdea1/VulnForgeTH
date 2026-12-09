"""Especificacion y validacion de una regla personalizada.

Una regla personalizada es un dato (nombre, patron, severidad...), no
codigo: no hay ningun campo que contenga Python, shell, ni ninguna otra
forma de instrucciones ejecutables. `validate_custom_rule_data` es el
unico punto de entrada para que algo definido por el usuario (un
formulario o un archivo JSON importado) se convierta en una regla
activa, y rechaza cualquier cosa que no encaje en el esquema fijo.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from vulnforge.core.models import ConfidenceLevel, Severity

MATCH_TYPES = (
    "header_missing", "header_present", "header_regex", "body_regex",
    "request_header_missing", "request_header_present", "request_header_regex",
    "request_body_regex", "status_code_equals", "method_equals", "url_regex",
)
_HEADER_TARGET_TYPES = (
    "header_missing", "header_present", "header_regex",
    "request_header_missing", "request_header_present", "request_header_regex",
)
_REGEX_TYPES = ("header_regex", "body_regex", "request_header_regex", "request_body_regex", "url_regex")


class CustomRuleError(Exception):
    """La definicion de la regla no es valida (falta un campo, regex
    invalida, valor fuera del conjunto permitido, etc.)."""


@dataclass
class CustomRuleSpec:
    name: str
    category: str
    severity: str
    confidence: str
    match_type: str
    match_target: str
    pattern: str
    description: str
    recommendation: str
    enabled: bool = True


def validate_custom_rule_data(data: dict) -> CustomRuleSpec:
    if not isinstance(data, dict):
        raise CustomRuleError("La definicion de la regla debe ser un objeto JSON.")

    name = str(data.get("name", "")).strip()
    if not name:
        raise CustomRuleError("La regla necesita un 'name'.")

    match_type = data.get("match_type", "")
    if match_type not in MATCH_TYPES:
        raise CustomRuleError(f"'match_type' debe ser uno de {MATCH_TYPES}, recibido: {match_type!r}")

    match_target = str(data.get("match_target", "")).strip()
    if match_type in _HEADER_TARGET_TYPES and not match_target:
        raise CustomRuleError(f"'match_target' (nombre del encabezado) es obligatorio para {match_type!r}.")
    if match_type == "status_code_equals":
        if not match_target.isdigit():
            raise CustomRuleError(
                f"'match_target' debe ser un codigo de estado numerico (ej. '403') para {match_type!r}, "
                f"recibido: {match_target!r}"
            )
    if match_type == "method_equals" and not match_target:
        raise CustomRuleError(f"'match_target' (metodo HTTP, ej. 'POST') es obligatorio para {match_type!r}.")

    pattern = str(data.get("pattern", ""))
    if match_type in _REGEX_TYPES:
        if not pattern:
            raise CustomRuleError(f"'pattern' (regex) es obligatorio para {match_type!r}.")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CustomRuleError(f"'pattern' no es una expresion regular valida: {exc}") from exc

    severity = data.get("severity", Severity.INFORMATIONAL.value)
    try:
        Severity(severity)
    except ValueError:
        raise CustomRuleError(
            f"'severity' debe ser uno de {[s.value for s in Severity]}, recibido: {severity!r}"
        )

    confidence = data.get("confidence", ConfidenceLevel.POTENTIAL.value)
    try:
        ConfidenceLevel(confidence)
    except ValueError:
        raise CustomRuleError(
            f"'confidence' debe ser uno de {[c.value for c in ConfidenceLevel]}, recibido: {confidence!r}"
        )

    return CustomRuleSpec(
        name=name,
        category=str(data.get("category", "custom")),
        severity=severity,
        confidence=confidence,
        match_type=match_type,
        match_target=match_target,
        pattern=pattern,
        description=str(data.get("description", "")),
        recommendation=str(data.get("recommendation", "")),
        enabled=bool(data.get("enabled", True)),
    )
