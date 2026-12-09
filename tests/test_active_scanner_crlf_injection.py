"""Prueba de integracion de la regla CRLF Injection: un servidor de
laboratorio que arma un encabezado de respuesta concatenando el valor
de un parametro SIN filtrar \\r\\n (vulnerable) y su contraparte que
quita esos caracteres antes de usarlo (segura)."""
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
        lang = qs.get("lang", [""])[0]

        if parts.path == "/set-lang":
            # Vulnerable: concatena el valor crudo del parametro en un
            # encabezado de respuesta propio, dejando pasar cualquier
            # \r\n - se escribe la respuesta a mano (sin send_header,
            # que SI escaparia los saltos de linea) para simular de
            # verdad el servidor vulnerable, byte a byte.
            body = b"ok"
            raw = (
                "HTTP/1.1 200 OK\r\n"
                f"X-Lang: {lang}\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("latin-1", errors="replace")
            self.wfile.write(raw)
            self.wfile.write(body)
            self.close_connection = True
            return

        if parts.path == "/set-lang-safe":
            # Segura: quita \r y \n antes de usar el valor.
            safe_lang = lang.replace("\r", "").replace("\n", "")
            body = b"ok"
            self.send_response(200)
            self.send_header("X-Lang", safe_lang)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()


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


def test_detects_crlf_injection_on_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/set-lang?lang=es",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    crlf_findings = [f for f in findings if f.rule_id == "crlf-injection"]
    assert len(crlf_findings) == 1
    assert crlf_findings[0].severity == "high"
    assert crlf_findings[0].confidence == "confirmed"


def test_no_false_positive_against_sanitized_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/set-lang-safe?lang=es",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    assert not any(f.rule_id == "crlf-injection" for f in findings)


def test_crlf_injection_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_crlf_injection=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/set-lang?lang=es",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ok",
    )
    assert not any(f.rule_id == "crlf-injection" for f in findings)
