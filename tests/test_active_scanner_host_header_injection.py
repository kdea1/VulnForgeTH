"""Prueba de integracion de la regla Host Header Injection: un servidor
de laboratorio que construye un enlace absoluto con el encabezado Host
recibido (vulnerable) y su contraparte con un dominio fijo (segura)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")

        if path == "/reset-password":
            # Vulnerable: arma el enlace de reseteo con el Host recibido, sin validar.
            body = f"Tu enlace: http://{host}/reset?token=abc123".encode()
            self._respond(200, body)
            return

        if path == "/reset-password-safe":
            # Segura: siempre usa un dominio fijo, ignora el Host recibido.
            body = b"Tu enlace: http://app-real.test/reset?token=abc123"
            self._respond(200, body)
            return

        self._respond(404, b"not found")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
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


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _engine(config: ActiveScanConfig | None = None) -> ActiveScanEngine:
    return ActiveScanEngine(_scope_manager(), config)


def test_detects_host_header_injection_on_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    baseline_body = f"Tu enlace: http://127.0.0.1:{port}/reset?token=abc123"
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/reset-password",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=baseline_body,
    )
    hh_findings = [f for f in findings if f.rule_id == "host-header-injection"]
    assert len(hh_findings) >= 1
    assert hh_findings[0].severity == "medium"
    assert hh_findings[0].confidence == "high_confidence"
    assert "vulnforge-host-header-check.invalid" in hh_findings[0].evidence


def test_no_false_positive_against_fixed_domain_endpoint(lab_server):
    port = lab_server.server_address[1]
    baseline_body = "Tu enlace: http://app-real.test/reset?token=abc123"
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/reset-password-safe",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=baseline_body,
    )
    assert not any(f.rule_id == "host-header-injection" for f in findings)


def test_host_header_injection_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    baseline_body = f"Tu enlace: http://127.0.0.1:{port}/reset?token=abc123"
    config = ActiveScanConfig(enable_host_header_injection=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/reset-password",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=baseline_body,
    )
    assert not any(f.rule_id == "host-header-injection" for f in findings)
