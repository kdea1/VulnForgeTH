"""Prueba de integracion de core.auth.session_check contra un servidor
de laboratorio que simula una sesion expirada (401) y una valida (200)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.auth.session_check import check_session_still_valid
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        token = self.headers.get("Authorization", "")
        if token == "Bearer valido":
            self._respond(200, b'{"usuario": "demo"}')
        else:
            self._respond(401, b'{"error": "no autorizado"}')

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules, allow_private_targets=True)


def test_valid_session_is_not_flagged_as_expired(lab_server):
    port = lab_server.server_address[1]
    result = check_session_still_valid(
        f"http://127.0.0.1:{port}/perfil", {"Authorization": "Bearer valido"}, _scope_manager()
    )
    assert result.status_code == 200
    assert result.likely_expired is False


def test_expired_session_is_flagged(lab_server):
    port = lab_server.server_address[1]
    result = check_session_still_valid(
        f"http://127.0.0.1:{port}/perfil", {"Authorization": "Bearer vencido"}, _scope_manager()
    )
    assert result.status_code == 401
    assert result.likely_expired is True


def test_out_of_scope_target_is_never_contacted(lab_server):
    port = lab_server.server_address[1]
    result = check_session_still_valid(
        f"http://127.0.0.1:{port}/perfil", {"Authorization": "Bearer valido"}, _scope_manager(allow=False)
    )
    assert result.status_code is None
    assert "alcance" in result.error.lower()
