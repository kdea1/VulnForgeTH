"""Prueba de integracion de la regla XPath Injection: un servidor de
laboratorio que simula una busqueda contra un documento XML evaluando
el valor del parametro dentro de una expresion XPath concatenada
(vulnerable, sin escapar comillas) y su contraparte parametrizada/
literal (segura). Mismo estilo de simulacion que
test_active_scanner_nosqli.py: no es un motor XPath real, solo
reproduce el comportamiento booleano que produciria uno vulnerable."""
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
        username = qs.get("username", [""])[0]

        if parts.path == "/search":
            # Simula //user[username='<valor>'] concatenado sin escapar:
            # la condicion ' or '1'='2 (siempre falsa) hace que la
            # busqueda no encuentre el nodo; cualquier otra cosa (incluida
            # ' or '1'='1, o el valor original) sigue encontrandolo, igual
            # que pasaria si el string se concatena tal cual en el XPath.
            if "'1'='2" in username:
                self._respond(200, b"Usuario no encontrado")
            else:
                self._respond(200, b"Usuario encontrado")
            return

        if parts.path == "/search-safe":
            # XPath parametrizado de verdad: el payload se trata como dato.
            body = b"Usuario encontrado" if username == "admin" else b"Usuario no encontrado"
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


def test_detects_xpath_injection_on_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?username=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="Usuario encontrado",
    )
    xpath_findings = [f for f in findings if f.rule_id == "xpath-injection-boolean"]
    assert len(xpath_findings) == 1
    assert xpath_findings[0].severity == "high"
    assert xpath_findings[0].confidence == "potential"


def test_no_false_positive_against_parameterized_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search-safe?username=admin",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="Usuario encontrado",
    )
    assert not any(f.rule_id == "xpath-injection-boolean" for f in findings)


def test_xpath_injection_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_xpath_injection=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?username=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="Usuario encontrado",
    )
    assert not any(f.rule_id == "xpath-injection-boolean" for f in findings)
