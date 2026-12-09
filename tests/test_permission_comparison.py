"""Prueba de integracion del comparador de permisos contra un servidor
de laboratorio que simula control de acceso real por rol: un recurso de
administrador que solo acepta el token 'admin', y un recurso publico
que acepta cualquier token.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from vulnforge.core.auth.comparison import build_access_difference_finding, compare_profiles_on_request
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        token = self.headers.get("Authorization", "")

        if path == "/admin/panel":
            if token == "Bearer admin-token":
                self._respond(200, b'{"panel": "secreto-de-administrador"}')
            else:
                self._respond(403, b'{"error": "prohibido"}')
            return

        if path == "/public/info":
            self._respond(200, b'{"info": "publica"}')
            return

        self._respond(404, b"not found")

    do_POST = do_GET  # el laboratorio responde igual a POST, para probar include_mutating_methods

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


def test_detects_real_access_difference_between_profiles(lab_server):
    port = lab_server.server_address[1]
    result = compare_profiles_on_request(
        method="GET", url=f"http://127.0.0.1:{port}/admin/panel", base_headers={},
        profile_a_name="Admin", profile_a_headers={"Authorization": "Bearer admin-token"},
        profile_b_name="Usuario normal", profile_b_headers={"Authorization": "Bearer user-token"},
        scope_manager=_scope_manager(),
    )
    assert result.status_a == 200
    assert result.status_b == 403
    assert result.access_differs is True

    findings = build_access_difference_finding(result)
    assert len(findings) == 1
    assert findings[0].rule_id == "authz-profile-access-difference"
    assert "Admin" in findings[0].evidence
    assert "Usuario normal" in findings[0].evidence


def test_no_difference_on_public_resource(lab_server):
    port = lab_server.server_address[1]
    result = compare_profiles_on_request(
        method="GET", url=f"http://127.0.0.1:{port}/public/info", base_headers={},
        profile_a_name="Admin", profile_a_headers={"Authorization": "Bearer admin-token"},
        profile_b_name="Usuario normal", profile_b_headers={"Authorization": "Bearer user-token"},
        scope_manager=_scope_manager(),
    )
    assert result.status_a == 200
    assert result.status_b == 200
    assert result.access_differs is False
    assert build_access_difference_finding(result) == []


def test_mutating_methods_require_explicit_opt_in(lab_server):
    port = lab_server.server_address[1]
    result = compare_profiles_on_request(
        method="POST", url=f"http://127.0.0.1:{port}/admin/panel", base_headers={},
        profile_a_name="Admin", profile_a_headers={"Authorization": "Bearer admin-token"},
        profile_b_name="Usuario normal", profile_b_headers={"Authorization": "Bearer user-token"},
        scope_manager=_scope_manager(),
    )
    assert result.status_a is None
    assert result.status_b is None
    assert "idempotente" in result.error.lower()


def test_mutating_methods_scanned_when_explicitly_enabled(lab_server):
    port = lab_server.server_address[1]
    result = compare_profiles_on_request(
        method="POST", url=f"http://127.0.0.1:{port}/admin/panel", base_headers={},
        profile_a_name="Admin", profile_a_headers={"Authorization": "Bearer admin-token"},
        profile_b_name="Usuario normal", profile_b_headers={"Authorization": "Bearer user-token"},
        scope_manager=_scope_manager(), include_mutating_methods=True,
    )
    assert result.status_a == 200
    assert result.status_b == 403
    assert result.access_differs is True


def test_out_of_scope_target_is_never_contacted(lab_server):
    port = lab_server.server_address[1]
    result = compare_profiles_on_request(
        method="GET", url=f"http://127.0.0.1:{port}/admin/panel", base_headers={},
        profile_a_name="Admin", profile_a_headers={"Authorization": "Bearer admin-token"},
        profile_b_name="Usuario normal", profile_b_headers={"Authorization": "Bearer user-token"},
        scope_manager=_scope_manager(allow=False),
    )
    assert result.status_a is None
    assert result.status_b is None
    assert "alcance" in result.error.lower()
