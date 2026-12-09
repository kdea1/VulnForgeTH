"""Prueba de integracion de la regla SQLi time-based (ciega): un
servidor de laboratorio que devuelve SIEMPRE la misma respuesta
generica sin importar la condicion booleana inyectada (para que el
boolean-based no detecte nada) pero duerme de verdad cuando reconoce
un payload de retraso tipo SLEEP/pg_sleep (vulnerable), y su
contraparte que nunca duerme (segura). Mismo patron que
test_active_scanner_rce_class.py para Command Injection: sleep real,
no simulado."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_GENERIC_BODY = b'{"status": "ok"}'


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        path = parts.path

        if path == "/search":
            name = qs.get("name", [""])[0]
            if "sleep(5)" in name.lower() or "pg_sleep(5)" in name.lower() or "delay '0:0:5'" in name.lower():
                time.sleep(5)
            # Respuesta IDENTICA siempre, sin importar la condicion
            # booleana inyectada - simula un endpoint ciego donde
            # boolean-based no tiene nada diferenciable que medir.
            self._respond(200, _GENERIC_BODY)
            return

        if path == "/search-safe":
            self._respond(200, _GENERIC_BODY)
            return

        self._respond(404, b"not found")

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


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _engine(config: ActiveScanConfig | None = None) -> ActiveScanEngine:
    return ActiveScanEngine(_scope_manager(), config)


def test_detects_time_based_sqli_when_boolean_based_is_blind(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?name=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body='{"status": "ok"}',
    )
    time_based = [f for f in findings if f.rule_id == "sqli-time-based"]
    assert len(time_based) == 1
    assert time_based[0].severity == "high"
    assert time_based[0].confidence == "high_confidence"
    # Y boolean-based NO debe disparar un falso positivo (la respuesta es identica siempre).
    assert not any(f.rule_id == "sqli-boolean-based" for f in findings)


def test_no_false_positive_against_safe_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search-safe?name=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body='{"status": "ok"}',
    )
    assert not any(f.rule_id == "sqli-time-based" for f in findings)


def test_sqli_rule_disabled_skips_time_based_too(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_sqli=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?name=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body='{"status": "ok"}',
    )
    assert not any(f.rule_id == "sqli-time-based" for f in findings)
