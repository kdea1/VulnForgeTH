"""Comparador de permisos entre dos perfiles de autenticacion (seccion
11: "comparar permisos y respuestas entre perfiles... comprobar acceso
a recursos segun el rol").

Esta es la pieza que faltaba para confirmar de verdad un IDOR/BOLA: las
fases anteriores (Fase 6, `id-manipulation-same-identity`) solo podian
probar con UNA identidad y dejaban el hallazgo como potencial. Aqui se
envia la MISMA solicitud dos veces, una por perfil, y se compara el
resultado real.

Sigue valiendo la misma cautela de siempre: una diferencia de acceso es
evidencia fuerte, pero una sola muestra nunca se marca como
"confirmado" sin reservas - ver `ConfidenceLevel` en el hallazgo que
genera.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding
from vulnforge.core.scope_manager import ScopeManager

IDEMPOTENT_METHODS = {"GET", "HEAD"}
_SUCCESS_RANGE = range(200, 300)
_AUTH_FAILURE_STATUSES = {401, 403}


@dataclass
class PermissionComparisonResult:
    method: str
    url: str
    profile_a_name: str
    profile_b_name: str
    status_a: int | None
    status_b: int | None
    length_a: int
    length_b: int
    body_identical: bool
    access_differs: bool
    error: str = ""


def compare_profiles_on_request(
    method: str,
    url: str,
    base_headers: dict,
    profile_a_name: str,
    profile_a_headers: dict,
    profile_b_name: str,
    profile_b_headers: dict,
    scope_manager: ScopeManager,
    body: str = "",
    include_mutating_methods: bool = False,
    timeout: float = 15.0,
    verify_tls: bool = True,
) -> PermissionComparisonResult:
    if method.upper() not in IDEMPOTENT_METHODS and not include_mutating_methods:
        return PermissionComparisonResult(
            method=method, url=url, profile_a_name=profile_a_name, profile_b_name=profile_b_name,
            status_a=None, status_b=None, length_a=0, length_b=0, body_identical=False,
            access_differs=False,
            error="Metodo no idempotente: active 'incluir metodos mutantes' para comparar POST/PUT/DELETE.",
        )

    decision = scope_manager.check(url)
    if not decision.allowed:
        return PermissionComparisonResult(
            method=method, url=url, profile_a_name=profile_a_name, profile_b_name=profile_b_name,
            status_a=None, status_b=None, length_a=0, length_b=0, body_identical=False,
            access_differs=False, error=f"Fuera de alcance: {decision.reason}",
        )

    try:
        with httpx.Client(verify=verify_tls, follow_redirects=False, timeout=timeout) as client:
            headers_a = {**(base_headers or {}), **(profile_a_headers or {})}
            headers_b = {**(base_headers or {}), **(profile_b_headers or {})}
            content = body.encode("utf-8") if body else None

            response_a = client.request(method, url, headers=headers_a, content=content)
            response_b = client.request(method, url, headers=headers_b, content=content)
    except httpx.HTTPError as exc:
        return PermissionComparisonResult(
            method=method, url=url, profile_a_name=profile_a_name, profile_b_name=profile_b_name,
            status_a=None, status_b=None, length_a=0, length_b=0, body_identical=False,
            access_differs=False, error=str(exc),
        )

    status_a, status_b = response_a.status_code, response_b.status_code
    access_differs = (
        (status_a in _SUCCESS_RANGE and status_b in _AUTH_FAILURE_STATUSES)
        or (status_b in _SUCCESS_RANGE and status_a in _AUTH_FAILURE_STATUSES)
    )

    return PermissionComparisonResult(
        method=method, url=url, profile_a_name=profile_a_name, profile_b_name=profile_b_name,
        status_a=status_a, status_b=status_b,
        length_a=len(response_a.content), length_b=len(response_b.content),
        body_identical=response_a.text == response_b.text,
        access_differs=access_differs,
    )


def build_access_difference_finding(result: PermissionComparisonResult) -> list[Finding]:
    if not result.access_differs:
        return []

    allowed_profile, denied_profile, allowed_status, denied_status = (
        (result.profile_a_name, result.profile_b_name, result.status_a, result.status_b)
        if result.status_a in _SUCCESS_RANGE
        else (result.profile_b_name, result.profile_a_name, result.status_b, result.status_a)
    )

    return [
        Finding(
            rule_id="authz-profile-access-difference",
            title=f"Diferencia de autorizacion confirmada entre '{allowed_profile}' y '{denied_profile}'",
            category="access-control",
            severity=Severity.HIGH.value,
            confidence=ConfidenceLevel.HIGH_CONFIDENCE.value,
            url=result.url,
            method=result.method,
            evidence=(
                f"Perfil '{allowed_profile}': {allowed_status}. "
                f"Perfil '{denied_profile}': {denied_status}. "
                "Misma solicitud exacta, solo cambian las credenciales."
            ),
            description=(
                "Se envio la MISMA solicitud (mismo metodo, URL, parametros y "
                f"cuerpo) con dos identidades distintas. El perfil '{allowed_profile}' "
                f"obtuvo acceso ({allowed_status}) mientras que '{denied_profile}' fue "
                f"rechazado ({denied_status}). Esta es una comparacion directa entre "
                "dos identidades reales (a diferencia de la heuristica de una sola "
                "identidad de fases anteriores), por lo que es evidencia solida de "
                "una diferencia de autorizacion - aunque una unica muestra no "
                "sustituye una revision manual del contexto (por ejemplo, confirmar "
                "que ambos perfiles deberian tener el mismo nivel de acceso a este "
                "recurso especifico)."
            ),
            recommendation=(
                "Revisar la logica de autorizacion de este endpoint: confirmar si "
                "la diferencia de acceso observada es la esperada segun el modelo "
                "de permisos de la aplicacion, o si representa una vulnerabilidad "
                "de control de acceso (IDOR/BOLA, escalada de privilegios, etc.)."
            ),
            engine="active",
        )
    ]
