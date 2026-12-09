"""Cruza lo que una especificacion OpenAPI DECLARA sobre autenticacion
(securitySchemes/securityDefinitions por endpoint, ya parseado en
`openapi_importer.ApiEndpointSpec.security_schemes`) contra lo que
realmente se observo en el trafico guardado (seccion 10: "API
Intelligence").

Un endpoint que la especificacion marca con un esquema de seguridad
pero que respondio 2xx a una solicitud real SIN ninguna credencial
visible (Authorization, Cookie, o un header tipo API-key) es un
candidato fuerte a autorizacion rota a nivel de funcion o
autenticacion faltante en el servidor, aunque este bien documentada en
el papel.

Esto NO es una prueba definitiva: la solicitud observada podria estar
autenticada por un medio no visible en las cabeceras capturadas (mTLS,
IP allowlisting, identidad inyectada por un proxy rio arriba) - por
eso la confianza nunca es CONFIRMED, solo HIGH_CONFIDENCE, y la
descripcion del hallazgo deja esto explicito para que el analista
confirme manualmente antes de reportarlo como una vulnerabilidad real.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from vulnforge.core.api.openapi_importer import OpenApiSpec, path_template_to_regex
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding

_CREDENTIAL_HEADER_MARKERS = (
    "authorization", "cookie", "api-key", "apikey", "api_key", "x-api-key", "x-auth-token",
)


@dataclass
class ObservedRequest:
    method: str
    url: str
    status_code: int | None
    request_headers: dict
    transaction_id: int | None


def _has_credentials(headers: dict) -> bool:
    for name in headers or {}:
        lowered = name.lower()
        if any(marker in lowered for marker in _CREDENTIAL_HEADER_MARKERS):
            return True
    return False


def check_declared_auth_not_enforced(
    spec: OpenApiSpec, observed: list[ObservedRequest]
) -> list[Finding]:
    findings: list[Finding] = []

    # Lo que NO depende del endpoint (si la solicitud respondio 2xx, si
    # trae credenciales, y su path ya parseado) se calcula una sola vez
    # por solicitud en vez de una vez POR CADA endpoint declarado -
    # evita volver a llamar urlsplit() y re-escanear las cabeceras E
    # veces para la misma solicitud.
    candidates: list[tuple[ObservedRequest, str]] = []
    for req in observed:
        if req.status_code is None or not (200 <= req.status_code < 300):
            continue
        if _has_credentials(req.request_headers):
            continue
        candidates.append((req, urlsplit(req.url or "").path))

    for endpoint in spec.endpoints:
        if not endpoint.security_schemes:
            continue  # la especificacion no declara que este endpoint necesite autenticacion

        full_template = (spec.base_path or "") + endpoint.path
        pattern = path_template_to_regex(full_template)
        pattern_no_base = path_template_to_regex(endpoint.path)

        for req, path in candidates:
            if (req.method or "").upper() != endpoint.method:
                continue
            if not (pattern.match(path) or pattern_no_base.match(path)):
                continue

            findings.append(
                Finding(
                    rule_id="api-declared-auth-not-enforced",
                    title=(
                        f"{endpoint.method} {full_template} respondio sin credenciales "
                        "pese a requerir autenticacion declarada en la especificacion"
                    ),
                    category="api-security",
                    severity=Severity.HIGH.value,
                    confidence=ConfidenceLevel.HIGH_CONFIDENCE.value,
                    url=req.url,
                    method=req.method,
                    evidence=(
                        f"La especificacion declara el esquema de seguridad "
                        f"{sorted(endpoint.security_schemes)} para {endpoint.method} "
                        f"{full_template}, pero la solicitud real a {req.url} respondio "
                        f"{req.status_code} sin cabecera Authorization/Cookie/API-key visible."
                    ),
                    description=(
                        "No prueba de forma definitiva que falte autenticacion real: la "
                        "solicitud observada podria estar autenticada por un medio no "
                        "visible en las cabeceras capturadas (mTLS, IP allowlisting, "
                        "identidad inyectada por un proxy). Si de verdad no hay ningun "
                        "control, es un endpoint protegido en el papel pero abierto en la "
                        "practica."
                    ),
                    recommendation=(
                        "Confirmar manualmente reenviando la solicitud sin ninguna "
                        "credencial desde un cliente limpio; si realmente responde 2xx, "
                        "aplicar en el servidor el control de autenticacion que la "
                        "especificacion ya declara, no solo documentarlo."
                    ),
                    transaction_id=req.transaction_id,
                    engine="api_auth",
                )
            )

    return findings
