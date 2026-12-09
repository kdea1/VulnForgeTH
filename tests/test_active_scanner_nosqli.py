"""Prueba de integracion de la regla NoSQL Injection: un servidor de
laboratorio que simula una consulta MongoDB $where construida por
concatenacion de strings (vulnerable) y su contraparte parametrizada
(segura)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        name = qs.get("name", [""])[0]

        if parts.path == "/search":
            # Simula un $where vulnerable: la condicion ' || '1'=='2 (falsa)
            # hace que la consulta no devuelva nada; cualquier otra cosa
            # (incluida la condicion verdadera ' || '1'=='1, o el valor
            # original sin payload) devuelve resultados, igual que
            # pasaria si el string se concatena tal cual dentro de $where.
            if "'1'=='2" in name:
                self._respond(200, b"Sin resultados")
            else:
                self._respond(200, b"5 resultados")
            return

        if parts.path == "/search-safe":
            # Parametrizado de verdad: el payload se trata como dato, nunca como codigo.
            body = b"5 resultados" if name == "admin" else b"0 resultados"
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


def test_detects_nosqli_on_where_based_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?name=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="5 resultados",
    )
    nosqli_findings = [f for f in findings if f.rule_id == "nosqli-where-boolean"]
    assert len(nosqli_findings) == 1
    assert nosqli_findings[0].severity == "high"
    assert nosqli_findings[0].confidence == "potential"


def test_no_false_positive_against_parameterized_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search-safe?name=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="5 resultados",
    )
    assert not any(f.rule_id == "nosqli-where-boolean" for f in findings)


def test_nosqli_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_nosqli=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?name=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="5 resultados",
    )
    assert not any(f.rule_id == "nosqli-where-boolean" for f in findings)
