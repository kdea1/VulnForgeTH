"""Prueba de integracion de la regla TRACE habilitado: un servidor de
laboratorio que hace eco de la solicitud TRACE (vulnerable) y su
contraparte que responde 405 a TRACE (segura)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._respond(200, b"ok")

    def do_TRACE(self):
        # Eco clasico de TRACE: devuelve la solicitud completa, encabezados incluidos.
        raw_request = f"TRACE {self.path} HTTP/1.1\r\n"
        for name, value in self.headers.items():
            raw_request += f"{name}: {value}\r\n"
        body = raw_request.encode()
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SafeLabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._respond(200, b"ok")

    def do_TRACE(self):
        self._respond(405, b"Method Not Allowed")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def vulnerable_lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def safe_lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SafeLabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _engine(config: ActiveScanConfig | None = None) -> ActiveScanEngine:
    return ActiveScanEngine(_scope_manager(), config)


def test_detects_trace_method_enabled(vulnerable_lab_server):
    port = vulnerable_lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    trace_findings = [f for f in findings if f.rule_id == "trace-method-enabled"]
    assert len(trace_findings) == 1
    assert trace_findings[0].severity == "medium"
    assert trace_findings[0].confidence == "confirmed"


def test_no_false_positive_when_trace_returns_405(safe_lab_server):
    port = safe_lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    assert not any(f.rule_id == "trace-method-enabled" for f in findings)


def test_trace_rule_can_be_disabled(vulnerable_lab_server):
    port = vulnerable_lab_server.server_address[1]
    config = ActiveScanConfig(enable_trace_method=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    assert not any(f.rule_id == "trace-method-enabled" for f in findings)
