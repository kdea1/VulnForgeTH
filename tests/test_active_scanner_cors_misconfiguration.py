"""Prueba de integracion de la regla CORS mal configurado: un servidor
de laboratorio con tres endpoints - uno que refleja cualquier Origin
con credenciales habilitadas (critico), uno que usa '*' junto con
credenciales (critico, variante del mismo bug), y uno con lista blanca
real (seguro)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_ALLOWED_ORIGIN = "https://app-real.test"


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        origin = self.headers.get("Origin", "")
        body = b'{"secret": "dato sensible"}'

        if path == "/api/reflects-origin":
            # Vulnerable: refleja cualquier Origin recibido y permite credenciales.
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self._finish(body)
            return

        if path == "/api/wildcard-with-credentials":
            # Vulnerable (variante): '*' no deberia combinarse con credentials=true.
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self._finish(body)
            return

        if path == "/api/allowlisted":
            # Seguro: solo permite el origen fijo real, rechaza cualquier otro.
            self.send_response(200)
            if origin == _ALLOWED_ORIGIN:
                self.send_header("Access-Control-Allow-Origin", _ALLOWED_ORIGIN)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self._finish(body)
            return

        if path == "/api/no-cors":
            # Seguro: no envia ningun encabezado CORS.
            self.send_response(200)
            self._finish(body)
            return

        self.send_response(404)
        self._finish(b"not found")

    def _finish(self, body: bytes) -> None:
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


def _scan(port: int, path: str, config: ActiveScanConfig | None = None):
    return _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}{path}",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body='{"secret": "dato sensible"}',
    )


def test_detects_reflected_origin_with_credentials(lab_server):
    port = lab_server.server_address[1]
    findings = _scan(port, "/api/reflects-origin")
    cors_findings = [f for f in findings if f.rule_id == "cors-misconfiguration"]
    assert len(cors_findings) >= 1
    assert cors_findings[0].severity == "critical"
    assert cors_findings[0].confidence == "confirmed"
    assert "vulnforge-cors-check.invalid" in cors_findings[0].evidence


def test_detects_wildcard_with_credentials(lab_server):
    port = lab_server.server_address[1]
    findings = _scan(port, "/api/wildcard-with-credentials")
    cors_findings = [f for f in findings if f.rule_id == "cors-misconfiguration"]
    assert len(cors_findings) >= 1
    # 'high', no 'critical': los navegadores modernos exigen que el
    # servidor refleje el Origin exacto para exponer la respuesta con
    # credenciales - un '*' literal es una mala configuracion real pero
    # menos explotable directamente que el reflejo exacto.
    assert cors_findings[0].severity == "high"


def test_no_false_positive_against_allowlisted_origin(lab_server):
    port = lab_server.server_address[1]
    findings = _scan(port, "/api/allowlisted")
    assert not any(f.rule_id == "cors-misconfiguration" for f in findings)


def test_no_false_positive_against_endpoint_without_cors(lab_server):
    port = lab_server.server_address[1]
    findings = _scan(port, "/api/no-cors")
    assert not any(f.rule_id == "cors-misconfiguration" for f in findings)


def test_cors_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_cors_misconfiguration=False)
    findings = _scan(port, "/api/reflects-origin", config)
    assert not any(f.rule_id == "cors-misconfiguration" for f in findings)
