"""Analisis de JSON Web Tokens (JWT) capturados en el trafico.

Decodifica el token SIN verificar su firma (igual que haria un
atacante: nunca se confia en el contenido de un JWT solo porque "tiene
forma de JWT") para detectar configuraciones inseguras que son moneda
corriente en bug bounty/pentest real:

- `alg: none` declarado en el header - el servidor que emitio o acepta
  un token asi no esta verificando ninguna firma.
- Secreto HMAC debil/adivinable (lista corta de errores DOCUMENTADOS
  publicamente como comunes - placeholders de tutoriales, valores de
  ejemplo de frameworks - no un diccionario de fuerza bruta generico).
  Si una de esas claves re-firma el mismo header+payload y coincide
  bit a bit con la firma real del token, es una confirmacion real, no
  una sospecha.
- Token sin `exp` (nunca vence) o ya vencido pero todavia en uso.
- Datos con nombre sensible viajando en el payload: el payload de un
  JWT esta codificado en base64, NO cifrado - es tan legible como
  texto plano para cualquiera que lo intercepte.

Regla PASIVA (no envia ninguna solicitud nueva): todo esto se calcula
sobre texto que ya esta en el request/response capturado.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding, PassiveExchange

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])")

_SENSITIVE_CLAIM_MARKERS = ("password", "pwd", "ssn", "credit_card", "secret", "api_key")

# Lista corta e intencionalmente acotada de secretos HMAC conocidos por
# aparecer en produccion por error (valores de ejemplo de tutoriales,
# placeholders de frameworks, o simplemente debiles). NO es un
# diccionario de fuerza bruta generico: es la lista de errores comunes
# documentados publicamente, para atrapar el caso real mas frecuente
# sin convertir esto en un cracker de proposito general.
_COMMON_WEAK_SECRETS = (
    "secret", "your-256-bit-secret", "changeme", "password", "jwt_secret",
    "mysecretkey", "supersecret", "1234567890", "secretkey", "key",
    "default", "test", "qwerty", "admin", "jwtsecret", "s3cr3t", "",
)

_HASH_BY_ALG = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


@dataclass
class DecodedJwt:
    raw: str
    header: dict
    payload: dict


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def find_jwt_candidates(text: str) -> list[str]:
    if not text:
        return []
    return list(dict.fromkeys(_JWT_RE.findall(text)))  # sin duplicados, preserva el orden


def decode_jwt_unverified(token: str) -> DecodedJwt | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return DecodedJwt(raw=token, header=header, payload=payload)


def find_weak_hmac_secret(token: str) -> str | None:
    """Solo aplica a HS256/HS384/HS512. Re-firma el mismo header+payload
    con cada candidato de la lista corta y compara con la firma REAL
    del token (bytes, no texto) - si coincide, el secreto quedo
    confirmado, no sospechado."""
    decoded = decode_jwt_unverified(token)
    if decoded is None:
        return None
    alg = (decoded.header.get("alg") or "").upper()
    hasher = _HASH_BY_ALG.get(alg)
    if hasher is None:
        return None
    header_b64, payload_b64, signature_b64 = token.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        real_signature = _b64url_decode(signature_b64)
    except (binascii.Error, ValueError):
        return None
    if not real_signature:
        return None
    for candidate in _COMMON_WEAK_SECRETS:
        expected = hmac.new(candidate.encode("utf-8"), signing_input, hasher).digest()
        if hmac.compare_digest(expected, real_signature):
            return candidate
    return None


def _sensitive_claims_present(payload: dict) -> list[str]:
    return [k for k in payload if any(marker in k.lower() for marker in _SENSITIVE_CLAIM_MARKERS)]


def _finding(
    exchange: PassiveExchange, rule_id: str, title: str, severity: Severity,
    confidence: ConfidenceLevel, evidence: str, description: str, recommendation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id, title=title, category="jwt", severity=severity.value,
        confidence=confidence.value, url=exchange.url, method=exchange.method,
        evidence=evidence, description=description, recommendation=recommendation,
        transaction_id=exchange.transaction_id, references=["https://datatracker.ietf.org/doc/html/rfc7519"],
    )


def _analyze_single_token(exchange: PassiveExchange, token: str) -> list[Finding]:
    decoded = decode_jwt_unverified(token)
    if decoded is None:
        return []
    out: list[Finding] = []
    alg = (decoded.header.get("alg") or "").lower()

    if alg == "none":
        out.append(_finding(
            exchange, "jwt-alg-none", "JWT con alg=\"none\" (sin firma)", Severity.CRITICAL,
            ConfidenceLevel.CONFIRMED, evidence=f"Header decodificado: {decoded.header}",
            description=(
                "El header del JWT declara alg=\"none\": el token no esta firmado. "
                "Si el servidor que lo acepta no rechaza explicitamente este algoritmo, "
                "cualquiera puede fabricar un token valido con cualquier payload."
            ),
            recommendation="Rechazar explicitamente alg=\"none\" en el validador de JWT del servidor; "
                           "forzar una lista blanca de algoritmos permitidos (nunca aceptar el que declare el token).",
        ))

    weak_secret = find_weak_hmac_secret(token)
    if weak_secret is not None:
        shown = weak_secret if weak_secret else "(cadena vacia)"
        out.append(_finding(
            exchange, "jwt-weak-hmac-secret", "JWT firmado con un secreto HMAC debil/adivinable",
            Severity.CRITICAL, ConfidenceLevel.CONFIRMED,
            evidence=f"La firma del token coincide con HMAC usando el secreto '{shown}'.",
            description=(
                "Se re-firmo el mismo header+payload del token con un secreto de una lista corta de "
                "errores conocidos y la firma resultante coincidio EXACTAMENTE con la firma real del "
                "token - esto confirma el secreto, permitiendo fabricar tokens arbitrarios (incluyendo "
                "escalar privilegios cambiando claims como 'role' o 'admin')."
            ),
            recommendation="Rotar el secreto de firma por uno generado criptograficamente al azar "
                           "(32+ bytes) y nunca reutilizar valores de ejemplo de documentacion/tutoriales.",
        ))

    if "exp" not in decoded.payload:
        out.append(_finding(
            exchange, "jwt-no-expiration", "JWT sin claim 'exp' (no vence nunca)", Severity.LOW,
            ConfidenceLevel.INFORMATIVE, evidence=f"Payload decodificado: {decoded.payload}",
            description="El token no declara fecha de expiracion: si se filtra, sigue siendo valido indefinidamente.",
            recommendation="Agregar 'exp' con una vida util corta, y renovar via refresh token.",
        ))
    else:
        exp = decoded.payload.get("exp")
        if isinstance(exp, (int, float)) and exp < time.time():
            out.append(_finding(
                exchange, "jwt-expired-but-sent", "JWT vencido todavia circulando en el trafico",
                Severity.MEDIUM, ConfidenceLevel.POTENTIAL,
                evidence=f"exp={exp} ya paso respecto al momento de este analisis.",
                description=(
                    "El token capturado ya vencio segun su propio claim 'exp'. Si el servidor "
                    "todavia lo acepta, la validacion de expiracion del lado del servidor podria "
                    "estar rota (esto NO se confirmo activamente, solo se observa que el cliente lo sigue enviando)."
                ),
                recommendation="Verificar manualmente que el servidor rechace tokens vencidos "
                               "(reenviar este mismo token y confirmar un 401/403).",
            ))

    sensitive = _sensitive_claims_present(decoded.payload)
    if sensitive:
        out.append(_finding(
            exchange, "jwt-sensitive-claim", "Datos de nombre sensible en el payload del JWT (en claro)",
            Severity.MEDIUM, ConfidenceLevel.POTENTIAL,
            evidence=f"Claims con nombre sensible: {sensitive}",
            description=(
                "El payload de un JWT esta codificado en base64, NO cifrado: cualquiera que "
                "intercepte el token puede leer estos campos como texto plano."
            ),
            recommendation="Nunca incluir contrasenas, secretos ni datos regulados (SSN, tarjetas) "
                           "en el payload de un JWT; usar un identificador de sesion opaco en su lugar.",
        ))

    return out


def check_jwt_vulnerabilities(exchange: PassiveExchange) -> list[Finding]:
    haystacks = [
        (exchange.request_headers or {}).get("Authorization", ""),
        (exchange.request_headers or {}).get("Cookie", ""),
        (exchange.response_headers or {}).get("Set-Cookie", ""),
        exchange.response_body or "",
    ]
    findings: list[Finding] = []
    seen: set[str] = set()
    for haystack in haystacks:
        for token in find_jwt_candidates(haystack):
            if token in seen:
                continue
            seen.add(token)
            findings.extend(_analyze_single_token(exchange, token))
    return findings
