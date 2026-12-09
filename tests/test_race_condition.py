"""Prueba de integracion real: un servidor de laboratorio con un
"cupon de un solo uso" deliberadamente vulnerable a condicion de
carrera (verifica-luego-marca con una ventana entre medio) confirma
que `probe_race_condition` detecta mas de un canje exitoso; su
contraparte SEGURA (verifica-y-marca atomico bajo un lock) confirma
que no se reporta un falso positivo.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.race_condition import probe_race_condition
from vulnforge.core.scope_manager import ScopeManager


class _VulnerableCouponHandler(BaseHTTPRequestHandler):
    """Verifica "no usado" y DESPUES marca "usado", con una ventana
    deliberada entre medio - el patron clasico de condicion de carrera
    en canje de cupones."""

    used = False
    redemptions = 0
    state_lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        with type(self).state_lock:
            already_used = type(self).used
        if not already_used:
            time.sleep(0.05)  # la ventana de la carrera
            with type(self).state_lock:
                type(self).used = True
                type(self).redemptions += 1
            body, status = b"coupon redeemed", 200
        else:
            body, status = b"coupon already used", 409
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SafeCouponHandler(BaseHTTPRequestHandler):
    """Verifica-y-marca atomicamente bajo el MISMO lock - sin ventana."""

    used = False
    redemptions = 0
    state_lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        with type(self).state_lock:
            if not type(self).used:
                type(self).used = True
                type(self).redemptions += 1
                body, status = b"coupon redeemed", 200
            else:
                body, status = b"coupon already used", 409
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


@pytest.fixture
def vulnerable_server():
    _VulnerableCouponHandler.used = False
    _VulnerableCouponHandler.redemptions = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableCouponHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def safe_server():
    _SafeCouponHandler.used = False
    _SafeCouponHandler.redemptions = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SafeCouponHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def test_detects_real_race_condition_against_vulnerable_coupon_endpoint(vulnerable_server):
    url = f"http://127.0.0.1:{vulnerable_server.server_address[1]}/redeem"
    result = probe_race_condition(_scope_manager(), "POST", url, {}, "", concurrency=10)

    assert len(result.attempts) == 10
    assert result.success_count >= 2  # mas de un canje "exitoso" registrado por el servidor
    assert result.suspected_race_condition is True
    assert _VulnerableCouponHandler.redemptions >= 2  # confirmado del lado del servidor, no solo por status


def test_no_false_positive_against_properly_synchronized_endpoint(safe_server):
    url = f"http://127.0.0.1:{safe_server.server_address[1]}/redeem"
    result = probe_race_condition(_scope_manager(), "POST", url, {}, "", concurrency=10)

    assert len(result.attempts) == 10
    assert result.success_count == 1
    assert result.suspected_race_condition is False
    assert _SafeCouponHandler.redemptions == 1


def test_out_of_scope_url_is_never_contacted():
    scope = ScopeManager(rules=[ScopeRule(host_pattern="otro-host.test", rule_type=ScopeRuleType.ALLOW)])
    result = probe_race_condition(scope, "POST", "http://127.0.0.1:1/redeem", {}, "", concurrency=5)
    assert result.attempts == []
    assert "alcance" in result.note.lower()


def test_concurrency_is_clamped_to_a_minimum_of_two():
    scope = ScopeManager(rules=[ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)], allow_private_targets=True)
    result = probe_race_condition(scope, "GET", "http://127.0.0.1:1/x", {}, "", concurrency=1, timeout_seconds=1)
    # puerto 1 no tiene nada escuchando -> todos los intentos fallan, pero
    # igual deben ser al menos 2 intentos (concurrency se eleva a un minimo de 2)
    assert len(result.attempts) == 2
