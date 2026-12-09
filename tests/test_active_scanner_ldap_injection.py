"""Prueba de integracion de la regla LDAP Injection: un servidor de
laboratorio que simula un filtro LDAP construido por concatenacion de
strings (vulnerable) y su contraparte que escapa los caracteres
especiales antes de usarlos (segura)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


def _escape_ldap(value: str) -> str:
    for char, escaped in (("\\", "\\5c"), ("*", "\\2a"), ("(", "\\28"), (")", "\\29"), ("\x00", "\\00")):
        value = value.replace(char, escaped)
    return value


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        uid = qs.get("uid", [""])[0]

        if parts.path == "/directory":
            # Simula: filtro = "(uid=" + uid + ")" evaluado por un
            # directorio LDAP real - una condicion que termina
            # combinada con "objectClass=*" (siempre verdadera) hace
            # que el filtro completo matchee cualquier entrada.
            filtro = f"(uid={uid})"
            if "objectClass=*" in filtro and "vulnforgeNoExiste" not in filtro:
                body = b"5 entradas encontradas"
            elif "objectClass=vulnforgeNoExiste" in filtro:
                body = b"0 entradas"
            else:
                body = b"1 entrada" if uid == "admin" else b"0 entradas"
            self._respond(200, body)
            return

        if parts.path == "/directory-safe":
            escaped = _escape_ldap(uid)
            body = b"1 entrada" if escaped == "admin" else b"0 entradas"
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


def test_detects_ldap_injection_on_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/directory?uid=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="0 entradas",
    )
    ldap_findings = [f for f in findings if f.rule_id == "ldap-injection-boolean"]
    assert len(ldap_findings) == 1
    assert ldap_findings[0].severity == "high"
    assert ldap_findings[0].confidence == "potential"


def test_no_false_positive_against_escaped_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/directory-safe?uid=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="0 entradas",
    )
    assert not any(f.rule_id == "ldap-injection-boolean" for f in findings)


def test_ldap_injection_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_ldap_injection=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/directory?uid=juan",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="0 entradas",
    )
    assert not any(f.rule_id == "ldap-injection-boolean" for f in findings)
