"""Flujos de OAuth2 asistidos para construir un AuthProfile sin que el
analista tenga que armar el header `Authorization: Bearer ...` a mano
copiando un token de las DevTools.

Dos modalidades, con una distincion de seguridad deliberada:

- **Client Credentials** (maquina a maquina): una sola solicitud POST al
  token endpoint con `client_id`/`client_secret` de la APLICACION (no de
  un usuario). No hay navegador ni humano involucrado.
- **Authorization Code + PKCE**: SI hay un usuario humano de por medio.
  Este modulo NUNCA ve ni pide la contrasena de ese usuario: abre la URL
  de autorizacion en el navegador REAL del analista (ahi, y solo ahi, se
  inicia sesion como cualquier usuario legitimo lo haria) y solo levanta
  un listener local de UN SOLO USO para capturar el "code" que el
  Authorization Server devuelve por redirect. La unica parte que este
  modulo automatiza es el intercambio code -> token contra el token
  endpoint, que no requiere ninguna credencial del usuario humano, solo
  `client_id`/`client_secret` de la aplicacion y el `code_verifier` PKCE
  generado aqui mismo.

httpx recibe un `transport` opcional (mismo patron que
`core.integrations.tickets`) para poder probar la construccion real de
las solicitudes sin tocar la red.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import socket
import time
import webbrowser
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

_TIMEOUT = 15.0


@dataclass
class OAuthTokenResult:
    ok: bool
    access_token: str = ""
    token_type: str = "Bearer"
    expires_in: int | None = None
    error: str = ""

    def as_bearer_value(self) -> str:
        """Lo que va en el campo "Valor" de un AuthProfile tipo bearer -
        `profile_builder.build_auth_headers` ya le agrega el prefijo
        "Bearer ", asi que aqui solo se devuelve el token crudo."""
        return self.access_token if self.ok else ""


def _parse_token_response(response: httpx.Response) -> OAuthTokenResult:
    if response.status_code >= 400:
        return OAuthTokenResult(
            ok=False, error=f"El servidor respondio {response.status_code}: {response.text[:300]}"
        )
    try:
        payload = response.json()
    except ValueError:
        return OAuthTokenResult(ok=False, error="La respuesta del token endpoint no es JSON valido.")
    access_token = payload.get("access_token", "")
    if not access_token:
        return OAuthTokenResult(ok=False, error="La respuesta no trae 'access_token'.")
    return OAuthTokenResult(
        ok=True, access_token=access_token, token_type=payload.get("token_type", "Bearer"),
        expires_in=payload.get("expires_in"),
    )


def fetch_client_credentials_token(
    token_url: str,
    client_id: str,
    client_secret: str,
    scope: str = "",
    *,
    transport: httpx.BaseTransport | None = None,
) -> OAuthTokenResult:
    data = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
    if scope:
        data["scope"] = scope
    try:
        with httpx.Client(timeout=_TIMEOUT, transport=transport) as client:
            response = client.post(token_url, data=data)
    except httpx.HTTPError as exc:
        return OAuthTokenResult(ok=False, error=f"No se pudo contactar el token endpoint: {exc}")
    return _parse_token_response(response)


def build_pkce_pair() -> tuple[str, str]:
    """(code_verifier, code_challenge) para Authorization Code + PKCE (RFC 7636)."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    challenge_digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(challenge_digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorization_url(
    authorize_url: str, client_id: str, redirect_uri: str, scope: str, state: str, code_challenge: str,
) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    separator = "&" if "?" in authorize_url else "?"
    return f"{authorize_url}{separator}{urlencode(params)}"


class RedirectCapture:
    """Servidor HTTP minimo de un solo uso en localhost: espera EXACTAMENTE
    un request de redirect del Authorization Server (con `?code=...&
    state=...` o `?error=...` en la query), lo guarda, responde una
    pagina de confirmacion al navegador del analista, y termina - no se
    queda escuchando indefinidamente ni acepta una segunda conexion.
    """

    def __init__(self, port: int = 0, host: str = "127.0.0.1"):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(1)
        self._sock.settimeout(0.5)
        self.host = host
        self.port = self._sock.getsockname()[1]
        self.code: str | None = None
        self.state: str | None = None
        self.error: str | None = None

    def wait_for_redirect(self, timeout: float = 120.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            try:
                self._handle_one_request(conn)
            finally:
                conn.close()
            return
        self.error = "Tiempo de espera agotado esperando el redirect de autorizacion."

    def _handle_one_request(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        request_line = b""
        while not request_line.endswith(b"\r\n") and len(request_line) < 8192:
            chunk = conn.recv(1)
            if not chunk:
                break
            request_line += chunk
        try:
            target = request_line.decode("latin-1").split(" ")[1]
        except IndexError:
            self.error = "No se pudo interpretar el redirect recibido."
            return
        query = parse_qs(urlparse(target).query)
        self.code = query.get("code", [None])[0]
        self.state = query.get("state", [None])[0]
        self.error = query.get("error_description", query.get("error", [None]))[0]

        body = "Autenticacion recibida. Ya puedes volver a VulnForgeTH.".encode("utf-8")
        response = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        try:
            conn.sendall(response)
        except OSError:
            pass

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


def run_authorization_code_flow(
    authorize_url: str,
    token_url: str,
    client_id: str,
    client_secret: str,
    scope: str = "",
    *,
    redirect_port: int = 0,
    wait_timeout: float = 120.0,
    open_browser=webbrowser.open,
    transport: httpx.BaseTransport | None = None,
) -> OAuthTokenResult:
    """Corre el flujo completo de punta a punta. `open_browser` es
    inyectable para poder probar el flujo sin abrir un navegador real
    (en produccion es `webbrowser.open`, que SI abre el navegador de
    verdad del analista para que inicie sesion el mismo).
    """
    verifier, challenge = build_pkce_pair()
    state = secrets.token_urlsafe(16)

    capture = RedirectCapture(port=redirect_port)
    try:
        redirect_uri = f"http://127.0.0.1:{capture.port}/callback"
        url = build_authorization_url(authorize_url, client_id, redirect_uri, scope, state, challenge)
        open_browser(url)
        capture.wait_for_redirect(timeout=wait_timeout)
    finally:
        capture.close()

    if capture.error:
        return OAuthTokenResult(ok=False, error=capture.error)
    if not capture.code:
        return OAuthTokenResult(ok=False, error="No se recibio un 'code' en el redirect de autorizacion.")
    if capture.state != state:
        return OAuthTokenResult(
            ok=False, error="El 'state' del redirect no coincide con el enviado (posible CSRF); se descarta."
        )

    data = {
        "grant_type": "authorization_code",
        "code": capture.code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": verifier,
    }
    if client_secret:
        data["client_secret"] = client_secret
    try:
        with httpx.Client(timeout=_TIMEOUT, transport=transport) as client:
            response = client.post(token_url, data=data)
    except httpx.HTTPError as exc:
        return OAuthTokenResult(ok=False, error=f"No se pudo contactar el token endpoint: {exc}")
    return _parse_token_response(response)
