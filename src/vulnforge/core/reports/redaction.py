"""Redaccion de secretos en el texto de evidencia antes de que entre en
un informe (seccion 20: "El informe... debe evitar incluir contraseñas,
cookies de sesion o tokens completos").

El resto de la aplicacion ya evita mostrar credenciales en la UI
(`core.http_client.redact_headers`, los perfiles de autenticacion de la
Fase 9), pero `Finding.evidence` es texto libre que puede contener un
fragmento literal de un header o de un cuerpo JSON (ej. el valor real
de una cookie, o una contraseña devuelta por una API insegura). Esta
funcion aplica una segunda pasada de redaccion especificamente sobre
ese texto libre antes de exportarlo en un informe.
"""
from __future__ import annotations

import re

_SENSITIVE_KEY_NAMES = (
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "private_key", "privatekey",
    "ssn", "credit_card", "card_number", "cvv", "client_secret", "authorization",
)

# "Set-Cookie: nombre=VALOR; ..." -> enmascara VALOR.
_SET_COOKIE_RE = re.compile(r"(Set-Cookie:\s*[^=;]+=)([^;\s]+)", re.IGNORECASE)

# "Authorization: Bearer VALOR" / "Authorization: Basic VALOR" -> enmascara VALOR.
_AUTH_HEADER_RE = re.compile(r"(Authorization:\s*(?:Bearer|Basic)\s+)(\S+)", re.IGNORECASE)

# 'password': 'VALOR' / "token"='VALOR' / password=VALOR, estilo JSON o query string.
_KEY_VALUE_RE = re.compile(
    r"(['\"]?(?:" + "|".join(_SENSITIVE_KEY_NAMES) + r")['\"]?\s*[:=]\s*['\"]?)([^'\",;&\s]+)",
    re.IGNORECASE,
)

_MASK = "***REDACTED***"


def redact_evidence_text(text: str) -> str:
    if not text:
        return text
    text = _SET_COOKIE_RE.sub(lambda m: m.group(1) + _MASK, text)
    text = _AUTH_HEADER_RE.sub(lambda m: m.group(1) + _MASK, text)
    text = _KEY_VALUE_RE.sub(lambda m: m.group(1) + _MASK, text)
    return text
