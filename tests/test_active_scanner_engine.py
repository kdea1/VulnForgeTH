"""Prueba de integracion del ActiveScanEngine contra un servidor de
laboratorio que simula deliberadamente: una SQLi detectable por error,
una SQLi booleana ciega, un XSS reflejado, un endpoint con IDs
predecibles y un SSRF real (el handler hace una solicitud saliente con
el parametro recibido). Cada caso vulnerable tiene su contraparte
"segura" para verificar que el motor NO produce falsos positivos.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

BASELINE_SEARCH_BODY = "<html>5 resultados encontrados</html>"


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        path = parts.path

        if path == "/search":
            q = qs.get("q", [""])[0]
            if "'" in q and "AND '1'='1" not in q and "AND '1'='2" not in q:
                body = ("Error: You have an error in your SQL syntax near '" + q + "'").encode()
                return self._respond(500, "text/plain", body)
            self._respond(200, "text/html", BASELINE_SEARCH_BODY.encode())
            return

        if path == "/search-blind":
            q = qs.get("q", [""])[0]
            if "AND '1'='2" in q:
                self._respond(200, "text/html", b"<html>Sin resultados</html>")
                return
            self._respond(200, "text/html", BASELINE_SEARCH_BODY.encode())
            return

        if path == "/safe-search":
            self._respond(200, "text/html", b"<html>Siempre igual, sin importar el payload</html>")
            return

        if path == "/profile":
            name = qs.get("name", [""])[0]
            self._respond(200, "text/html", f"<html><body>Hola {name}</body></html>".encode())
            return

        if path == "/safe-profile":
            name = qs.get("name", [""])[0]
            escaped = name.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            self._respond(200, "text/html", f"<html><body>Hola {escaped}</body></html>".encode())
            return

        if path == "/item":
            item_id = qs.get("id", ["0"])[0]
            self._respond(200, "text/html", f"<html>Item numero {item_id}</html>".encode())
            return

        if path == "/fetch":
            url = qs.get("url", [""])[0]
            if url:
                try:
                    urllib.request.urlopen(url, timeout=3).read()
                except Exception:
                    pass
            self._respond(200, "text/html", b"<html>ok</html>")
            return

        if path == "/safe-fetch":
            self._respond(200, "text/html", b"<html>ok, nunca hace la solicitud real</html>")
            return

        self._respond(404, "text/plain", b"not found")

    do_POST = do_GET  # el laboratorio responde igual a POST, para probar include_mutating_methods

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


# --- SQL Injection ----------------------------------------------------
def test_detects_error_based_sqli(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert any(f.rule_id == "sqli-error-based" for f in findings)


def test_detects_boolean_based_sqli(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search-blind?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert any(f.rule_id == "sqli-boolean-based" for f in findings)


def test_safe_endpoint_yields_no_sqli_finding(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/safe-search?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html>Siempre igual, sin importar el payload</html>",
    )
    assert not any(f.rule_id.startswith("sqli-") for f in findings)


# --- XSS reflejado ------------------------------------------------------
def test_detects_reflected_xss(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/profile?name=test",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html><body>Hola test</body></html>",
    )
    assert any(f.rule_id == "reflected-xss" for f in findings)


def test_escaped_output_yields_no_xss_finding(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/safe-profile?name=test",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html><body>Hola test</body></html>",
    )
    assert not any(f.rule_id == "reflected-xss" for f in findings)


# --- Manipulacion de ID (heuristica, una sola identidad) ----------------
def test_detects_id_manipulation_same_identity(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/item?id=123",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html>Item numero 123</html>",
    )
    id_findings = [f for f in findings if f.rule_id == "id-manipulation-same-identity"]
    assert len(id_findings) == 1
    assert "IDOR" in id_findings[0].description or "autorizacion" in id_findings[0].description.lower()


# --- SSRF (confirmado via collaborator local, solo en modo laboratorio) -
def test_detects_ssrf_via_local_collaborator(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(ssrf_wait_seconds=1.0)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/fetch?url=http://127.0.0.1:1/placeholder",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html>ok</html>",
    )
    assert any(f.rule_id == "ssrf-confirmed-via-local-collaborator" for f in findings)


def test_non_vulnerable_url_param_yields_no_ssrf_finding(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(ssrf_wait_seconds=1.0)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/safe-fetch?url=http://127.0.0.1:1/placeholder",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html>ok, nunca hace la solicitud real</html>",
    )
    assert not any(f.rule_id == "ssrf-confirmed-via-local-collaborator" for f in findings)


def test_ssrf_check_skipped_outside_lab_mode(lab_server):
    port = lab_server.server_address[1]
    # Sin allow_private_targets, el propio alcance bloquearia el collaborator loopback.
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    scope_manager = ScopeManager(rules=[rule], allow_private_targets=False)
    # 127.0.0.1 es loopback: sin modo laboratorio, ScopeManager ya lo bloquea,
    # asi que ni siquiera el /fetch original se podria escanear; usamos esto
    # para confirmar que el motor no intenta nada cuando el alcance no lo permite.
    engine = ActiveScanEngine(scope_manager, ActiveScanConfig(ssrf_wait_seconds=1.0))
    findings = engine.scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/fetch?url=x",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="<html>ok</html>",
    )
    assert findings == []


# --- Controles de seguridad del propio motor ----------------------------
def test_mutating_methods_are_skipped_by_default(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/search?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert findings == []  # POST no se escanea sin include_mutating_methods=True


def test_mutating_methods_scanned_when_explicitly_enabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(include_mutating_methods=True)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/search?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert any(f.rule_id == "sqli-error-based" for f in findings)


def test_zero_request_budget_yields_no_findings(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(max_requests_per_transaction=0)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert findings == []


def test_out_of_scope_target_yields_no_findings_even_if_vulnerable(lab_server):
    port = lab_server.server_address[1]
    # ScopeManager sin ninguna regla ALLOW: deny-by-default.
    scope_manager = ScopeManager(rules=[], allow_private_targets=True)
    engine = ActiveScanEngine(scope_manager)
    findings = engine.scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search?q=1",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert findings == []


def test_no_injection_points_yields_no_findings(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/search",
        request_headers={}, request_body="",
        baseline_status=200, baseline_response_body=BASELINE_SEARCH_BODY,
    )
    assert findings == []
