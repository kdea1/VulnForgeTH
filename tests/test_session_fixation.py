"""Pruebas de core.scanner.session_fixation contra un servidor de
laboratorio real: uno que NO rota el identificador de sesion al
autenticar (vulnerable), uno que SI lo rota (seguro), y el caso donde
no hay ninguna cookie de sesion reconocible para comparar."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.session_fixation import probe_session_fixation
from vulnforge.core.scope_manager import ScopeManager


class _NoRotationHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        # Vulnerable: nunca emite Set-Cookie, el ID que trajo el cliente sigue valido.
        body = b"Bienvenido"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _RotatesHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = b"Bienvenido"
        self.send_response(200)
        self.send_header("Set-Cookie", "sessionid=nuevo-id-rotado-999; Path=/; HttpOnly")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


@pytest.fixture
def no_rotation_server():
    server = _start(_NoRotationHandler)
    yield server
    server.shutdown()


@pytest.fixture
def rotates_server():
    server = _start(_RotatesHandler)
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def test_detects_missing_session_rotation(no_rotation_server):
    port = no_rotation_server.server_address[1]
    result = probe_session_fixation(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/login",
        {"Cookie": "sessionid=pre-auth-fijo-123"}, "user=admin&pass=x",
    )
    assert result.ran is True
    assert result.session_fixation_suspected is True
    assert result.session_cookie_name == "sessionid"
    assert result.pre_auth_value == "pre-auth-fijo-123"
    assert result.post_auth_value is None


def test_no_false_positive_when_session_is_rotated(rotates_server):
    port = rotates_server.server_address[1]
    result = probe_session_fixation(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/login",
        {"Cookie": "sessionid=pre-auth-fijo-123"}, "user=admin&pass=x",
    )
    assert result.ran is True
    assert result.session_fixation_suspected is False
    assert result.post_auth_value == "nuevo-id-rotado-999"


def test_no_recognizable_session_cookie_does_not_run(no_rotation_server):
    port = no_rotation_server.server_address[1]
    result = probe_session_fixation(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/login",
        {"Cookie": "theme=dark; lang=es"}, "user=admin&pass=x",
    )
    assert result.ran is False
    assert result.session_fixation_suspected is False


def test_out_of_scope_url_does_not_run():
    scope = ScopeManager(rules=[ScopeRule(host_pattern="otro-host.test", rule_type=ScopeRuleType.ALLOW)])
    result = probe_session_fixation(
        scope, "POST", "http://127.0.0.1:9/login", {"Cookie": "sessionid=x"}, "",
    )
    assert result.ran is False
