"""Pruebas del flujo OAuth2 asistido (core.auth.oauth_flow).

Client Credentials se prueba con httpx.MockTransport (sin red, mismo
patron que core.integrations.tickets). Authorization Code se prueba de
punta a punta con un listener local REAL: en vez de abrir un navegador
de verdad, `open_browser` se sustituye por una funcion que actua como
"el navegador" -se conecta por socket crudo al redirect_uri igual que
lo haria un browser real siguiendo la redireccion del Authorization
Server- confirmando que el `RedirectCapture` recibe de verdad el code
y el state por la red, no solo en memoria.
"""
from __future__ import annotations

import socket
import threading
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from vulnforge.core.auth.oauth_flow import (
    RedirectCapture,
    build_authorization_url,
    build_pkce_pair,
    fetch_client_credentials_token,
    run_authorization_code_flow,
)


# --- Client Credentials -------------------------------------------------

def test_client_credentials_success():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/token"
        body = request.read().decode()
        assert "grant_type=client_credentials" in body
        assert "client_id=svc1" in body
        return httpx.Response(200, json={"access_token": "abc123", "token_type": "Bearer", "expires_in": 3600})

    transport = httpx.MockTransport(handler)
    result = fetch_client_credentials_token(
        "https://auth.test/token", "svc1", "secret1", transport=transport
    )
    assert result.ok
    assert result.access_token == "abc123"
    assert result.expires_in == 3600
    assert result.as_bearer_value() == "abc123"


def test_client_credentials_http_error_status():
    transport = httpx.MockTransport(lambda req: httpx.Response(401, text="invalid_client"))
    result = fetch_client_credentials_token("https://auth.test/token", "bad", "bad", transport=transport)
    assert not result.ok
    assert "401" in result.error


def test_client_credentials_missing_access_token_in_response():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"foo": "bar"}))
    result = fetch_client_credentials_token("https://auth.test/token", "a", "b", transport=transport)
    assert not result.ok
    assert "access_token" in result.error


def test_client_credentials_includes_scope_when_given():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = request.read().decode()
        return httpx.Response(200, json={"access_token": "x"})

    transport = httpx.MockTransport(handler)
    fetch_client_credentials_token("https://auth.test/token", "a", "b", scope="read write", transport=transport)
    assert "scope=read" in captured["body"]


# --- PKCE / URL de autorizacion ------------------------------------------

def test_pkce_pair_challenge_is_derived_from_verifier_sha256():
    import base64
    import hashlib

    verifier, challenge = build_pkce_pair()
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == expected


def test_build_authorization_url_contains_required_params():
    url = build_authorization_url(
        "https://idp.test/authorize", "client1", "http://127.0.0.1:9999/callback", "openid", "state1", "chall1"
    )
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    assert qs["response_type"] == ["code"]
    assert qs["client_id"] == ["client1"]
    assert qs["state"] == ["state1"]
    assert qs["code_challenge"] == ["chall1"]
    assert qs["code_challenge_method"] == ["S256"]


# --- RedirectCapture (listener local real) ------------------------------

def test_redirect_capture_receives_code_and_state_over_a_real_socket():
    capture = RedirectCapture(port=0)

    def _fake_browser_follows_redirect():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((capture.host, capture.port))
            s.sendall(b"GET /callback?code=xyz&state=st1 HTTP/1.1\r\nHost: x\r\n\r\n")
            s.recv(1024)

    t = threading.Thread(target=_fake_browser_follows_redirect)
    t.start()
    capture.wait_for_redirect(timeout=3)
    t.join(timeout=3)
    capture.close()

    assert capture.code == "xyz"
    assert capture.state == "st1"
    assert capture.error is None


def test_redirect_capture_times_out_when_nothing_arrives():
    capture = RedirectCapture(port=0)
    capture.wait_for_redirect(timeout=0.3)
    capture.close()
    assert capture.error is not None
    assert capture.code is None


def test_redirect_capture_reports_authorization_server_error():
    capture = RedirectCapture(port=0)

    def _fake_browser_follows_error_redirect():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((capture.host, capture.port))
            s.sendall(b"GET /callback?error=access_denied&error_description=El+usuario+rechazo HTTP/1.1\r\nHost: x\r\n\r\n")
            s.recv(1024)

    t = threading.Thread(target=_fake_browser_follows_error_redirect)
    t.start()
    capture.wait_for_redirect(timeout=3)
    t.join(timeout=3)
    capture.close()

    assert capture.code is None
    assert "rechazo" in capture.error or "access_denied" in capture.error


# --- Flujo completo Authorization Code + PKCE ----------------------------

def test_authorization_code_flow_end_to_end_with_fake_browser():
    token_calls = {}

    def token_handler(request: httpx.Request) -> httpx.Response:
        body = request.read().decode()
        token_calls["body"] = body
        assert "grant_type=authorization_code" in body
        assert "code=real-code-123" in body
        assert "code_verifier=" in body
        return httpx.Response(200, json={"access_token": "final-token", "token_type": "Bearer"})

    transport = httpx.MockTransport(token_handler)

    def _fake_browser(url: str) -> None:
        # Simula al navegador real siguiendo la URL de autorizacion:
        # extrae el state real (generado adentro de la funcion, no
        # conocido de antemano) y responde con el redirect esperado.
        qs = parse_qs(urlparse(url).query)
        redirect_uri = qs["redirect_uri"][0]
        state = qs["state"][0]
        parsed_redirect = urlparse(redirect_uri)

        def _connect_and_redirect():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((parsed_redirect.hostname, parsed_redirect.port))
                s.sendall(
                    f"GET /callback?code=real-code-123&state={state} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
                )
                s.recv(1024)

        threading.Thread(target=_connect_and_redirect).start()

    result = run_authorization_code_flow(
        "https://idp.test/authorize", "https://idp.test/token", "client1", "secret1", scope="openid",
        wait_timeout=5, open_browser=_fake_browser, transport=transport,
    )

    assert result.ok
    assert result.access_token == "final-token"


def test_authorization_code_flow_rejects_mismatched_state():
    def _fake_browser_with_wrong_state(url: str) -> None:
        qs = parse_qs(urlparse(url).query)
        redirect_uri = qs["redirect_uri"][0]
        parsed_redirect = urlparse(redirect_uri)

        def _connect_and_redirect():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((parsed_redirect.hostname, parsed_redirect.port))
                s.sendall(b"GET /callback?code=whatever&state=NOT-THE-REAL-STATE HTTP/1.1\r\nHost: x\r\n\r\n")
                s.recv(1024)

        threading.Thread(target=_connect_and_redirect).start()

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"access_token": "should-not-be-reached"}))
    result = run_authorization_code_flow(
        "https://idp.test/authorize", "https://idp.test/token", "client1", "secret1",
        wait_timeout=5, open_browser=_fake_browser_with_wrong_state, transport=transport,
    )
    assert not result.ok
    assert "state" in result.error.lower()


def test_authorization_code_flow_propagates_authorization_server_denial():
    def _fake_browser_denies(url: str) -> None:
        qs = parse_qs(urlparse(url).query)
        redirect_uri = qs["redirect_uri"][0]
        parsed_redirect = urlparse(redirect_uri)

        def _connect_and_redirect():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((parsed_redirect.hostname, parsed_redirect.port))
                s.sendall(b"GET /callback?error=access_denied HTTP/1.1\r\nHost: x\r\n\r\n")
                s.recv(1024)

        threading.Thread(target=_connect_and_redirect).start()

    result = run_authorization_code_flow(
        "https://idp.test/authorize", "https://idp.test/token", "client1", "secret1",
        wait_timeout=5, open_browser=_fake_browser_denies,
    )
    assert not result.ok
    assert "access_denied" in result.error
