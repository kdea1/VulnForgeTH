"""Prueba de integracion de las 4 reglas activas agregadas a pedido del
usuario: Path Traversal, Command Injection (basada en tiempo), SSTI y
XXE. Cada una contra un endpoint deliberadamente vulnerable y su
contraparte segura, para verificar que no hay falsos positivos.
"""
from __future__ import annotations

import re
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_ENTITY_RE = re.compile(r'SYSTEM\s+"([^"]+)"')


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        path = parts.path

        if path == "/files":
            name = qs.get("name", [""])[0]
            decoded = name.replace("%2f", "/").replace("%2F", "/")
            if "etc/passwd" in decoded:
                self._respond(200, "text/plain", b"root:x:0:0:root:/root:/bin/bash\n")
            elif "win.ini" in decoded:
                self._respond(200, "text/plain", b"[extensions]\nfor 16-bit app support\n")
            else:
                self._respond(200, "text/plain", b"contenido normal del archivo\n")
            return

        if path == "/files-safe":
            self._respond(200, "text/plain", b"contenido normal del archivo\n")
            return

        if path == "/ping":
            host = qs.get("host", [""])[0]
            if "sleep 5" in host:
                time.sleep(5)
            self._respond(200, "text/plain", b"ping ok\n")
            return

        if path == "/ping-safe":
            self._respond(200, "text/plain", b"ping ok\n")
            return

        if path == "/render":
            name = qs.get("name", [""])[0]
            if "7*113" in name:
                self._respond(200, "text/html", b"<html>Resultado: 791</html>")
            else:
                self._respond(200, "text/html", f"<html>Hola {name}</html>".encode())
            return

        if path == "/render-safe":
            name = qs.get("name", [""])[0]
            self._respond(200, "text/html", f"<html>Hola {name}</html>".encode())
            return

        self._respond(404, "text/plain", b"not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw_body = self.rfile.read(length) if length else b""
        body_text = raw_body.decode("utf-8", "replace")

        if self.path == "/xxe":
            match = _ENTITY_RE.search(body_text)
            if match:
                try:
                    urllib.request.urlopen(match.group(1), timeout=3).read()
                except Exception:
                    pass
            self._respond(200, "application/xml", b"<foo>ok</foo>")
            return

        if self.path == "/xxe-safe":
            self._respond(200, "application/xml", b"<foo>ok (no se resuelven entidades)</foo>")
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


# --- Path Traversal ---------------------------------------------------
def test_detects_path_traversal(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/files?name=documento.txt",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="contenido normal del archivo\n",
    )
    assert any(f.rule_id == "path-traversal" for f in findings)


def test_safe_endpoint_yields_no_path_traversal_finding(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/files-safe?name=documento.txt",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="contenido normal del archivo\n",
    )
    assert not any(f.rule_id == "path-traversal" for f in findings)


# --- Command Injection -------------------------------------------------
def test_detects_time_based_command_injection(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/ping?host=127.0.0.1",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ping ok\n",
    )
    assert any(f.rule_id == "command-injection-time-based" for f in findings)


def test_safe_endpoint_yields_no_command_injection_finding(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/ping-safe?host=127.0.0.1",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="ping ok\n",
    )
    assert not any(f.rule_id == "command-injection-time-based" for f in findings)


# --- SSTI ---------------------------------------------------------------
def test_detects_ssti(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/render?name=invitado",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="<html>Hola invitado</html>",
    )
    assert any(f.rule_id == "ssti" for f in findings)


def test_safe_endpoint_yields_no_ssti_finding(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/render-safe?name=invitado",
        request_headers={}, request_body="", baseline_status=200,
        baseline_response_body="<html>Hola invitado</html>",
    )
    assert not any(f.rule_id == "ssti" for f in findings)


# --- XXE -----------------------------------------------------------
def test_detects_xxe_via_local_collaborator(lab_server):
    port = lab_server.server_address[1]
    # XXE siempre viaja en un POST con cuerpo XML: hay que habilitar
    # metodos mutantes explicitamente, igual que cualquier otra prueba
    # activa contra un endpoint que no es GET/HEAD (mismo guardia de
    # seguridad del motor, por diseno).
    config = ActiveScanConfig(xxe_wait_seconds=1.0, include_mutating_methods=True)
    baseline_body = '<?xml version="1.0"?><foo>bar</foo>'
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/xxe",
        request_headers={"Content-Type": "application/xml"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body="<foo>ok</foo>",
    )
    assert any(f.rule_id == "xxe-confirmed-via-local-collaborator" for f in findings)


def test_xxe_not_scanned_for_post_without_opting_into_mutating_methods(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(xxe_wait_seconds=1.0)  # include_mutating_methods=False (por defecto)
    baseline_body = '<?xml version="1.0"?><foo>bar</foo>'
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/xxe",
        request_headers={"Content-Type": "application/xml"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body="<foo>ok</foo>",
    )
    assert findings == []


def test_safe_endpoint_yields_no_xxe_finding(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(xxe_wait_seconds=1.0, include_mutating_methods=True)
    baseline_body = '<?xml version="1.0"?><foo>bar</foo>'
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/xxe-safe",
        request_headers={"Content-Type": "application/xml"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body="<foo>ok</foo>",
    )
    assert not any(f.rule_id == "xxe-confirmed-via-local-collaborator" for f in findings)


def test_xxe_skipped_for_non_xml_body(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(xxe_wait_seconds=1.0)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/files?name=x",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="contenido normal del archivo\n",
    )
    assert not any(f.rule_id == "xxe-confirmed-via-local-collaborator" for f in findings)


# --- Controles de seguridad del motor (aplican tambien a estas reglas) --
def test_disabled_rules_do_not_run(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(
        enable_sqli=False, enable_xss=False, enable_id_manipulation=False, enable_ssrf=False,
        enable_path_traversal=False, enable_command_injection=False, enable_ssti=False, enable_xxe=False,
    )
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/files?name=x",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="contenido normal del archivo\n",
    )
    assert findings == []


def test_out_of_scope_target_never_contacted_for_new_rules(lab_server):
    port = lab_server.server_address[1]
    scope_manager = ScopeManager(rules=[], allow_private_targets=True)  # deny-by-default
    engine = ActiveScanEngine(scope_manager)
    findings = engine.scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/files?name=x",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body="contenido normal del archivo\n",
    )
    assert findings == []
