"""Analisis pasivo especifico de API REST: exposicion de propiedades
sensibles en cuerpos JSON (seccion 10: "exposicion de propiedades
sensibles"). Es logica pura sobre una transaccion ya registrada, en el
mismo espiritu que `core.scanner.passive` pero especializada en la
estructura de un documento JSON en vez de en encabezados/cookies.
"""
from __future__ import annotations

import json

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding

SENSITIVE_JSON_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "private_key", "privatekey",
    "ssn", "social_security_number", "credit_card", "card_number", "cvv",
    "client_secret",
}


def _walk_json_for_sensitive_keys(node, path: tuple = ()) -> list[tuple[str, object]]:
    hits: list[tuple[str, object]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key.lower() in SENSITIVE_JSON_KEYS and value not in (None, "", []):
                hits.append((".".join(str(p) for p in path + (key,)), value))
            hits.extend(_walk_json_for_sensitive_keys(value, path + (key,)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            hits.extend(_walk_json_for_sensitive_keys(value, path + (index,)))
    return hits


def check_sensitive_json_exposure(
    method: str, url: str, response_headers: dict, response_body: str, transaction_id: int | None
) -> list[Finding]:
    content_type = ""
    for key, value in (response_headers or {}).items():
        if key.lower() == "content-type":
            content_type = value
            break
    if "json" not in content_type.lower():
        return []

    try:
        data = json.loads(response_body or "")
    except (ValueError, TypeError):
        return []

    hits = _walk_json_for_sensitive_keys(data)
    if not hits:
        return []

    preview = "; ".join(f"{path}={str(value)[:40]!r}" for path, value in hits[:5])
    return [
        Finding(
            rule_id="api-sensitive-json-key-exposed",
            title=f"Respuesta JSON expone {len(hits)} propiedad(es) con nombre sensible",
            category="api-security",
            severity=Severity.MEDIUM.value,
            confidence=ConfidenceLevel.POTENTIAL.value,
            url=url,
            method=method,
            evidence=preview,
            description=(
                "La respuesta JSON incluye una o mas claves cuyo nombre sugiere "
                "informacion sensible (contraseña, token, clave de API, etc.). "
                "Esto no confirma que el valor sea un secreto real y explotable "
                "(podria ser un placeholder, un valor ya revocado o un campo "
                "null/ofuscado en otros casos) - requiere revision manual del "
                "valor concreto."
            ),
            recommendation=(
                "Evitar devolver estos campos en respuestas de API salvo que sea "
                "estrictamente necesario; si lo es, enmascarar el valor (ej. "
                "mostrar solo los ultimos 4 caracteres) en vez de devolverlo completo."
            ),
            transaction_id=transaction_id,
            engine="api",
        )
    ]
