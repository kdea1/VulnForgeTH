"""Prueba de Session Fixation: reenvia la solicitud de autenticacion
EXACTA capturada (misma Cookie que el cliente ya tenia antes de
autenticarse) y compara el identificador de sesion antes y despues del
login. Si el servidor NO emite un Set-Cookie con un valor NUEVO para
el nombre de cookie que parece ser la sesion, el mismo identificador
sigue siendo valido despues de autenticarse - un atacante que haya
fijado ese valor en la victima ANTES del login (ej. via un enlace con
el ID de sesion en la URL, o simplemente porque el sitio no rota el ID
al crear la cuenta) queda con una sesion autenticada valida sin
necesitar robar nada despues.

Heuristica, no una prueba exhaustiva: no hay forma de confirmar black-
box que el servidor realmente "acepte" el identificador viejo como
autenticado sin una segunda solicitud a un endpoint protegido (fuera
de alcance de esta prueba); el hallazgo que genera queda en confianza
POTENTIAL.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

import httpx

from vulnforge.core.scope_manager import ScopeManager

_SESSION_COOKIE_NAME_RE = re.compile(
    r"^(sessionid|session|sess|phpsessid|jsessionid|asp\.net_sessionid|sid|connect\.sid)$",
    re.IGNORECASE,
)


@dataclass
class SessionFixationResult:
    ran: bool
    session_cookie_name: str | None
    pre_auth_value: str | None
    post_auth_value: str | None
    session_fixation_suspected: bool
    note: str


def _parse_cookie_header(raw: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if "=" in part:
            name, value = part.split("=", 1)
            cookies[name.strip()] = value.strip()
    return cookies


def _find_session_cookie(cookies: dict[str, str]) -> tuple[str, str] | None:
    for name, value in cookies.items():
        if _SESSION_COOKIE_NAME_RE.match(name):
            return name, value
    return None


def _parse_set_cookie_values(response: httpx.Response) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in response.headers.get_list("set-cookie"):
        first_part = raw.split(";", 1)[0]
        if "=" in first_part:
            name, value = first_part.split("=", 1)
            values[name.strip()] = value.strip()
    return values


def probe_session_fixation(
    scope_manager: ScopeManager,
    method: str,
    url: str,
    headers: dict,
    body: str,
    timeout_seconds: float = 15.0,
    verify_upstream_tls: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> SessionFixationResult:
    decision = scope_manager.check(url)
    if not decision.allowed:
        return SessionFixationResult(
            ran=False, session_cookie_name=None, pre_auth_value=None, post_auth_value=None,
            session_fixation_suspected=False, note=f"Fuera de alcance: {decision.reason}",
        )

    raw_cookie_header = ""
    for name, value in (headers or {}).items():
        if name.lower() == "cookie":
            raw_cookie_header = value
            break

    pre_auth_cookies = _parse_cookie_header(raw_cookie_header)
    found = _find_session_cookie(pre_auth_cookies)
    if found is None:
        return SessionFixationResult(
            ran=False, session_cookie_name=None, pre_auth_value=None, post_auth_value=None,
            session_fixation_suspected=False,
            note=(
                "La solicitud original no llevaba ninguna cookie con nombre de sesion reconocible "
                "(sessionid/session/phpsessid/jsessionid/sid/connect.sid/...) - no hay nada que comparar."
            ),
        )
    cookie_name, pre_auth_value = found

    content = body.encode("utf-8") if body else None
    with httpx.Client(
        verify=verify_upstream_tls, follow_redirects=False, timeout=timeout_seconds, transport=transport
    ) as client:
        try:
            response = client.request(method, url, headers=dict(headers or {}), content=content)
        except httpx.HTTPError as exc:
            return SessionFixationResult(
                ran=False, session_cookie_name=cookie_name, pre_auth_value=pre_auth_value, post_auth_value=None,
                session_fixation_suspected=False, note=f"No se pudo reenviar la solicitud: {exc}",
            )

    new_cookies = _parse_set_cookie_values(response)
    post_auth_value = new_cookies.get(cookie_name)

    if post_auth_value is None:
        suspected = True
        note = (
            f"La respuesta no emitio un nuevo Set-Cookie para '{cookie_name}': el identificador de "
            f"sesion sigue siendo el mismo que tenia el cliente ANTES de esta solicitud "
            f"({pre_auth_value!r}). Si esta solicitud autentica al usuario, el servidor no esta "
            "rotando el identificador de sesion al cambiar de privilegio."
        )
    elif post_auth_value == pre_auth_value:
        suspected = True
        note = (
            f"La respuesta volvio a emitir '{cookie_name}' con el MISMO valor que ya tenia el cliente "
            f"antes de esta solicitud ({pre_auth_value!r}). El identificador de sesion no cambio al "
            "autenticarse."
        )
    else:
        suspected = False
        note = (
            f"La respuesta emitio un nuevo valor para '{cookie_name}' ({post_auth_value!r}), distinto "
            f"del que tenia el cliente antes ({pre_auth_value!r}) - el servidor SI rota el identificador "
            "de sesion al autenticarse."
        )

    return SessionFixationResult(
        ran=True, session_cookie_name=cookie_name, pre_auth_value=pre_auth_value, post_auth_value=post_auth_value,
        session_fixation_suspected=suspected, note=note,
    )
