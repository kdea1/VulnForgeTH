"""Comprueba si un perfil de autenticacion sigue vivo (seccion 11:
"Detectar expiracion de sesiones"). Envia UNA sola solicitud de solo
lectura (GET) a una URL de prueba que el analista indica, y clasifica
la respuesta de forma conservadora: nunca afirma "la sesion es valida"
solo porque la solicitud no fallo, ya que un 200 generico no prueba que
el contenido devuelto sea realmente el de un usuario autenticado.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from vulnforge.core.scope_manager import ScopeManager

_AUTH_FAILURE_STATUSES = {401, 403}


@dataclass
class SessionCheckResult:
    url: str
    status_code: int | None
    likely_expired: bool
    error: str = ""


def check_session_still_valid(
    url: str,
    headers: dict,
    scope_manager: ScopeManager,
    timeout: float = 15.0,
    verify_tls: bool = True,
) -> SessionCheckResult:
    decision = scope_manager.check(url)
    if not decision.allowed:
        return SessionCheckResult(url=url, status_code=None, likely_expired=False, error=f"Fuera de alcance: {decision.reason}")

    try:
        with httpx.Client(verify=verify_tls, follow_redirects=False, timeout=timeout) as client:
            response = client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        return SessionCheckResult(url=url, status_code=None, likely_expired=False, error=str(exc))

    likely_expired = response.status_code in _AUTH_FAILURE_STATUSES
    return SessionCheckResult(url=url, status_code=response.status_code, likely_expired=likely_expired)
