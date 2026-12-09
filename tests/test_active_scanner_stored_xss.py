"""Prueba de integracion de la regla de XSS almacenado: a diferencia del
XSS reflejado (mismo request/response), aqui se envia un marcador en una
solicitud y se verifica en una SEGUNDA solicitud, SEPARADA, al mismo
recurso - el patron real de "lo guardo en un comentario/perfil y se ve
sin escapar despues".
"""
from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_COMMENTS: list[str] = []
_SAFE_COMMENTS: list[str] = []


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        path = parts.path
        text = qs.get("text", [""])[0]

        if path == "/comment":
            if text:
                _COMMENTS.append(text)
            rendered = "".join(f"<p>{c}</p>" for c in _COMMENTS)
            self._respond(200, "text/html", f"<html>{rendered}</html>".encode())
            return

        if path == "/comment-safe":
            if text:
                _SAFE_COMMENTS.append(html.escape(text))
            rendered = "".join(f"<p>{c}</p>" for c in _SAFE_COMMENTS)
            self._respond(200, "text/html", f"<html>{rendered}</html>".encode())
            return

        self._respond(404, "text/plain", b"not found")

    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    _COMMENTS.clear()
    _SAFE_COMMENTS.clear()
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


def test_detects_stored_xss_on_a_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/comment?text=hola",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="<html><p>hola</p></html>",
    )
    stored = [f for f in findings if f.rule_id == "stored-xss"]
    assert len(stored) == 1
    assert stored[0].confidence == "high_confidence"
    assert stored[0].severity == "high"
    assert "svg onload" in stored[0].evidence.lower()


def test_does_not_flag_a_safe_endpoint_that_escapes_stored_content(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/comment-safe?text=hola",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="<html><p>hola</p></html>",
    )
    assert not any(f.rule_id == "stored-xss" for f in findings)


def test_stored_xss_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(
        enable_sqli=False, enable_xss=False, enable_id_manipulation=False, enable_ssrf=False,
        enable_path_traversal=False, enable_command_injection=False, enable_ssti=False, enable_xxe=False,
        enable_stored_xss=False,
    )
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/comment?text=hola",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="<html><p>hola</p></html>",
    )
    assert findings == []
