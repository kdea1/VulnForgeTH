"""Pruebas del motor de rate limiting (core.scanner.rate_limit) contra
servidores de laboratorio REALES: uno que SI bloquea despues de N
intentos (con codigo 429) y uno que nunca limita (siempre 401), para
confirmar deteccion real y ausencia de falsos positivos.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.rate_limit import probe_rate_limiting
from vulnforge.core.scope_manager import ScopeManager


class _ThrottledLoginHandler(BaseHTTPRequestHandler):
    attempt_count = 0
    lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        with type(self).lock:
            type(self).attempt_count += 1
            count = type(self).attempt_count
        if count > 5:
            body = b"Too many attempts, try again later"
            status = 429
        else:
            body = b"invalid credentials"
            status = 401
        self._respond(status, body)

    def _respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _UnthrottledLoginHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = b"invalid credentials"
        self.send_response(401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


@pytest.fixture
def throttled_server():
    _ThrottledLoginHandler.attempt_count = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ThrottledLoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def unthrottled_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UnthrottledLoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def test_detects_real_throttling_after_several_attempts(throttled_server):
    url = f"http://127.0.0.1:{throttled_server.server_address[1]}/login"
    result = probe_rate_limiting(_scope_manager(), "POST", url, {}, "", attempts=10)

    assert len(result.attempts) == 10
    assert result.throttle_detected is True
    assert any(a.status_code == 429 for a in result.attempts)


def test_no_false_positive_when_truly_unthrottled(unthrottled_server):
    url = f"http://127.0.0.1:{unthrottled_server.server_address[1]}/login"
    result = probe_rate_limiting(_scope_manager(), "POST", url, {}, "", attempts=10)

    assert len(result.attempts) == 10
    assert result.throttle_detected is False
    assert all(a.status_code == 401 for a in result.attempts)
    assert "no es concluyente" in result.note.lower()


def test_out_of_scope_url_is_never_contacted():
    scope = ScopeManager(rules=[ScopeRule(host_pattern="otro-host.test", rule_type=ScopeRuleType.ALLOW)])
    result = probe_rate_limiting(scope, "POST", "http://127.0.0.1:1/login", {}, "", attempts=5)
    assert result.attempts == []
    assert "alcance" in result.note.lower()


def test_attempts_is_clamped_to_a_minimum_of_two(unthrottled_server):
    url = f"http://127.0.0.1:{unthrottled_server.server_address[1]}/login"
    result = probe_rate_limiting(_scope_manager(), "POST", url, {}, "", attempts=1)
    assert len(result.attempts) == 2
