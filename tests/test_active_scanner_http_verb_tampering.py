"""Prueba de integracion de la regla HTTP Verb Tampering: un servidor
de laboratorio que bloquea GET/POST (403) pero acepta un
X-HTTP-Method-Override (vulnerable), y otro que ademas deja pasar HEAD
sin control (vulnerable, variante distinta), contra uno que aplica el
mismo control a todo (seguro)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


class _OverrideBypassHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._respond(403, b"forbidden")

    def do_POST(self):
        if self.headers.get("X-HTTP-Method-Override") == "GET":
            self._respond(200, b"panel de administracion")
            return
        self._respond(403, b"forbidden")

    def do_HEAD(self):
        self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _HeadBypassHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._respond(403, b"forbidden")

    def do_POST(self):
        self._respond(403, b"forbidden")

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SafeHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._respond(403, b"forbidden")

    def do_POST(self):
        self._respond(403, b"forbidden")

    def do_HEAD(self):
        self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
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
def override_bypass_server():
    server = _start(_OverrideBypassHandler)
    yield server
    server.shutdown()


@pytest.fixture
def head_bypass_server():
    server = _start(_HeadBypassHandler)
    yield server
    server.shutdown()


@pytest.fixture
def safe_server():
    server = _start(_SafeHandler)
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _engine(config: ActiveScanConfig | None = None) -> ActiveScanEngine:
    return ActiveScanEngine(_scope_manager(), config)


def _scan(port: int, config: ActiveScanConfig | None = None):
    return _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/admin",
        request_headers={}, request_body="", baseline_status=403, baseline_response_body="forbidden",
    )


def test_detects_method_override_bypass(override_bypass_server):
    port = override_bypass_server.server_address[1]
    findings = _scan(port)
    tampering = [f for f in findings if f.rule_id == "http-verb-tampering"]
    assert len(tampering) == 1
    assert tampering[0].severity == "high"
    assert tampering[0].confidence == "confirmed"


def test_detects_head_bypass(head_bypass_server):
    port = head_bypass_server.server_address[1]
    findings = _scan(port)
    assert any(f.rule_id == "http-verb-tampering-head" for f in findings)


def test_no_false_positive_against_consistent_control(safe_server):
    port = safe_server.server_address[1]
    findings = _scan(port)
    assert not any(f.rule_id.startswith("http-verb-tampering") for f in findings)


def test_rule_does_not_run_when_baseline_is_not_blocked(override_bypass_server):
    port = override_bypass_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/admin",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    assert not any(f.rule_id.startswith("http-verb-tampering") for f in findings)


def test_verb_tampering_rule_can_be_disabled(override_bypass_server):
    port = override_bypass_server.server_address[1]
    config = ActiveScanConfig(enable_http_verb_tampering=False)
    findings = _scan(port, config)
    assert not any(f.rule_id.startswith("http-verb-tampering") for f in findings)
