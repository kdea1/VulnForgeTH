"""Pruebas de deteccion de soft-block por latencia creciente
(core.scanner.rate_limit): un servidor de laboratorio que tarda
progresivamente mas por intento SIN devolver ninguna senal explicita
(vulnerable a que esto pase desapercibido con el chequeo viejo), y su
contraparte de latencia constante (segura, sin falso positivo)."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.rate_limit import probe_rate_limiting
from vulnforge.core.scope_manager import ScopeManager

_ATTEMPTS = 9


class _GrowingLatencyHandler(BaseHTTPRequestHandler):
    attempt_count = 0
    lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        with type(self).lock:
            type(self).attempt_count += 1
            count = type(self).attempt_count
        time.sleep(count * 0.05)  # tarda cada vez mas, sin devolver ninguna senal explicita
        body = b"invalid credentials"
        self.send_response(401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ConstantLatencyHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        time.sleep(0.02)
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
def growing_latency_server():
    _GrowingLatencyHandler.attempt_count = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GrowingLatencyHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def constant_latency_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ConstantLatencyHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def test_detects_soft_block_via_growing_latency(growing_latency_server):
    port = growing_latency_server.server_address[1]
    result = probe_rate_limiting(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/login", {}, "user=admin&pass=x",
        attempts=_ATTEMPTS,
    )
    assert result.throttle_detected is False  # nunca hubo 429 ni mensaje explicito
    assert result.soft_block_suspected is True
    assert "soft-block" in result.note.lower()


def test_no_false_positive_with_constant_latency(constant_latency_server):
    port = constant_latency_server.server_address[1]
    result = probe_rate_limiting(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/login", {}, "user=admin&pass=x",
        attempts=_ATTEMPTS,
    )
    assert result.soft_block_suspected is False


def test_no_soft_block_claim_with_too_few_attempts(constant_latency_server):
    port = constant_latency_server.server_address[1]
    result = probe_rate_limiting(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/login", {}, "user=admin&pass=x",
        attempts=3,
    )
    assert result.soft_block_suspected is False
