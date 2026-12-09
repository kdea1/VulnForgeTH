"""Prueba de integracion de la regla de Open Redirect: un servidor de
laboratorio con un endpoint que redirige CIEGAMENTE al valor de un
parametro (vulnerable) y su contraparte que valida contra una lista
blanca (segura).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_ALLOWED_PATHS = {"/dashboard", "/perfil"}


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        destino = qs.get("next", [""])[0]

        if parts.path == "/login":
            # Vulnerable: redirige al valor crudo del parametro, sin validar nada.
            self.send_response(302)
            self.send_header("Location", destino)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parts.path == "/login-safe":
            # Seguro: solo redirige si el destino esta en la lista blanca de rutas propias.
            target = destino if destino in _ALLOWED_PATHS else "/dashboard"
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _engine(config: ActiveScanConfig | None = None) -> ActiveScanEngine:
    return ActiveScanEngine(_scope_manager(), config)


def test_detects_open_redirect_on_a_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/login?next=/dashboard",
        request_headers={}, request_body="", baseline_status=302, baseline_response_body="",
    )
    redirect_findings = [f for f in findings if f.rule_id == "open-redirect"]
    assert len(redirect_findings) == 1
    assert redirect_findings[0].severity == "medium"
    assert redirect_findings[0].confidence == "confirmed"
    assert "vulnforge-redirect-check.invalid" in redirect_findings[0].evidence


def test_no_false_positive_against_whitelisted_redirect(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/login-safe?next=/dashboard",
        request_headers={}, request_body="", baseline_status=302, baseline_response_body="",
    )
    assert not any(f.rule_id == "open-redirect" for f in findings)


def test_open_redirect_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_open_redirect=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/login?next=/dashboard",
        request_headers={}, request_body="", baseline_status=302, baseline_response_body="",
    )
    assert not any(f.rule_id == "open-redirect" for f in findings)
