"""Motor de Match & Replace: reglas que MODIFICAN automaticamente cada
request/response que pasa por el proxy (a diferencia de
`core.proxy.interception.InterceptionController`, que solo decide si
PAUSAR para que el analista las edite a mano).

Pensado para casos de uso tipicos de auditoria manual: inyectar un header
de autorizacion en cada request sin tener que repetirlo en Repeater,
reemplazar un dominio de staging por el de produccion, enmascarar un
token en el cuerpo de la respuesta mientras se graba una demo, etc.

El servidor proxy maneja cada conexion en su propio hilo (ver
`core.proxy.http_proxy_server`), por eso `MatchReplaceEngine` protege su
lista de reglas con un lock, igual que `InterceptionController`.
"""
from __future__ import annotations

import fnmatch
import re
import threading

from vulnforge.core.models import MatchReplaceRule, MatchReplaceStage, MatchReplaceTarget


def _rule_applies_to_host(rule: MatchReplaceRule, host: str) -> bool:
    pattern = rule.host_pattern or "*"
    return fnmatch.fnmatch((host or "").lower(), pattern.lower())


def _safe_sub(pattern: str, replacement: str, text: str) -> str:
    try:
        return re.sub(pattern, replacement, text)
    except re.error:
        # Regex invalida en la regla: se ignora esa regla en vez de tumbar
        # la conexion del proxy.
        return text


def _apply_to_headers(headers: dict, pattern: str, replacement: str) -> dict:
    new_headers: dict = {}
    for name, value in headers.items():
        line = _safe_sub(pattern, replacement, f"{name}: {value}")
        new_name, sep, new_value = line.partition(":")
        if sep:
            new_headers[new_name.strip()] = new_value.strip()
        else:
            new_headers[name] = value
    return new_headers


def _apply_to_body(body: bytes, pattern: str, replacement: str) -> bytes:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    new_text = _safe_sub(pattern, replacement, text)
    return new_text.encode("utf-8")


def apply_rules_to_request(
    rules: list[MatchReplaceRule], host: str, url: str, headers: dict, body: bytes
) -> tuple[str, dict, bytes]:
    for rule in rules:
        if not rule.enabled or rule.stage != MatchReplaceStage.REQUEST:
            continue
        if not _rule_applies_to_host(rule, host):
            continue
        if rule.target == MatchReplaceTarget.URL:
            url = _safe_sub(rule.match_pattern, rule.replace_with, url)
        elif rule.target == MatchReplaceTarget.HEADER:
            headers = _apply_to_headers(headers, rule.match_pattern, rule.replace_with)
        elif rule.target == MatchReplaceTarget.BODY:
            body = _apply_to_body(body, rule.match_pattern, rule.replace_with)
    return url, headers, body


def apply_rules_to_response(
    rules: list[MatchReplaceRule], host: str, headers: dict, body: bytes
) -> tuple[dict, bytes]:
    for rule in rules:
        if not rule.enabled or rule.stage != MatchReplaceStage.RESPONSE:
            continue
        if not _rule_applies_to_host(rule, host):
            continue
        if rule.target == MatchReplaceTarget.HEADER:
            headers = _apply_to_headers(headers, rule.match_pattern, rule.replace_with)
        elif rule.target == MatchReplaceTarget.BODY:
            body = _apply_to_body(body, rule.match_pattern, rule.replace_with)
    return headers, body


class MatchReplaceEngine:
    """Thread-safe: lo comparten el proxy (un hilo por conexion) y la UI
    (hilo de Qt), igual que `InterceptionController`.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: list[MatchReplaceRule] = []

    def set_rules(self, rules: list[MatchReplaceRule]) -> None:
        with self._lock:
            self._rules = list(rules)

    def apply_request(self, host: str, url: str, headers: dict, body: bytes) -> tuple[str, dict, bytes]:
        with self._lock:
            rules = list(self._rules)
        return apply_rules_to_request(rules, host, url, headers, body)

    def apply_response(self, host: str, headers: dict, body: bytes) -> tuple[dict, bytes]:
        with self._lock:
            rules = list(self._rules)
        return apply_rules_to_response(rules, host, headers, body)
