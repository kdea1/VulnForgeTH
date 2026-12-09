"""Ejecuta reglas personalizadas (ya validadas) sobre una transaccion.

Mismo contrato que `core.scanner.passive.engine.run_passive_rules`: solo
lee datos ya obtenidos (`PassiveExchange`), nunca envia nada por la red
ni ejecuta codigo del usuario - la unica "logica" posible es la que
describe `CustomRuleSpec` (falta/presencia de un encabezado de
respuesta o de solicitud, una regex sobre un encabezado/cuerpo de
cualquiera de los dos lados, una regex sobre la URL, o una
coincidencia exacta de codigo de estado/metodo HTTP).
"""
from __future__ import annotations

import re

from vulnforge.core.extensions.rule_spec import CustomRuleSpec
from vulnforge.core.scanner.finding import Finding, PassiveExchange


def _get_header(headers: dict, name: str) -> str | None:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return value
    return None


def _rule_matches(rule: CustomRuleSpec, exchange: PassiveExchange) -> str | None:
    """Devuelve el texto de evidencia si la regla dispara, o None."""
    headers = exchange.response_headers or {}
    request_headers = exchange.request_headers or {}

    if rule.match_type == "header_missing":
        if _get_header(headers, rule.match_target) is None:
            return f"No se encontro el encabezado de respuesta '{rule.match_target}'."
        return None

    if rule.match_type == "header_present":
        value = _get_header(headers, rule.match_target)
        if value is not None:
            return f"{rule.match_target}: {value}"
        return None

    if rule.match_type == "header_regex":
        value = _get_header(headers, rule.match_target)
        if value is not None and re.search(rule.pattern, value):
            return f"{rule.match_target}: {value}  (coincide con /{rule.pattern}/)"
        return None

    if rule.match_type == "body_regex":
        body = exchange.response_body or ""
        match = re.search(rule.pattern, body)
        if match:
            return f"Coincidencia en el cuerpo de respuesta con /{rule.pattern}/: {match.group(0)[:200]!r}"
        return None

    if rule.match_type == "request_header_missing":
        if _get_header(request_headers, rule.match_target) is None:
            return f"No se encontro el encabezado de solicitud '{rule.match_target}'."
        return None

    if rule.match_type == "request_header_present":
        value = _get_header(request_headers, rule.match_target)
        if value is not None:
            return f"Solicitud: {rule.match_target}: {value}"
        return None

    if rule.match_type == "request_header_regex":
        value = _get_header(request_headers, rule.match_target)
        if value is not None and re.search(rule.pattern, value):
            return f"Solicitud: {rule.match_target}: {value}  (coincide con /{rule.pattern}/)"
        return None

    if rule.match_type == "request_body_regex":
        body = exchange.request_body or ""
        match = re.search(rule.pattern, body)
        if match:
            return f"Coincidencia en el cuerpo de solicitud con /{rule.pattern}/: {match.group(0)[:200]!r}"
        return None

    if rule.match_type == "status_code_equals":
        if exchange.status_code is not None and str(exchange.status_code) == rule.match_target:
            return f"Codigo de estado: {exchange.status_code}"
        return None

    if rule.match_type == "method_equals":
        if (exchange.method or "").upper() == rule.match_target.upper():
            return f"Metodo: {exchange.method}"
        return None

    if rule.match_type == "url_regex":
        if re.search(rule.pattern, exchange.url or ""):
            return f"URL {exchange.url}  (coincide con /{rule.pattern}/)"
        return None

    return None  # match_type desconocido: no dispara (ya deberia haberse rechazado al validar)


def run_custom_rules(exchange: PassiveExchange, rules: list[CustomRuleSpec]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        if not rule.enabled:
            continue
        try:
            evidence = _rule_matches(rule, exchange)
        except re.error:
            continue  # defensa extra: una regex rota en runtime no debe tumbar el escaneo
        if evidence is None:
            continue
        findings.append(
            Finding(
                rule_id=f"custom:{rule.name}",
                title=rule.name,
                category=rule.category,
                severity=rule.severity,
                confidence=rule.confidence,
                url=exchange.url,
                method=exchange.method,
                evidence=evidence,
                description=rule.description,
                recommendation=rule.recommendation,
                transaction_id=exchange.transaction_id,
                engine="custom",
            )
        )
    return findings
