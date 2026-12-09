"""Prueba de integracion de las reglas de Cache Poisoning / Web Cache
Deception: un servidor de laboratorio vulnerable a ambas tecnicas y su
contraparte segura (no refleja el header no-confiable, y no sirve
contenido dinamico con extension estatica falsa / no es cacheable).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_PAGE_BODY = "<html><body>Bienvenido a tu cuenta, Juan</body></html>"


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        forwarded_host = self.headers.get("X-Forwarded-Host", "")

        if path == "/home":
            # Vulnerable a cache poisoning: refleja X-Forwarded-Host en un
            # enlace "canonical" Y marca la respuesta como cacheable.
            body = f"<html><link rel='canonical' href='http://{forwarded_host}/home'></html>".encode()
            self._respond(200, body, cacheable=True)
            return

        if path == "/home-safe":
            # Seguro: ignora X-Forwarded-Host, y ademas marca la respuesta
            # como no cacheable.
            body = b"<html><link rel='canonical' href='http://app-real.test/home'></html>"
            self._respond(200, body, cacheable=False)
            return

        if path == "/account/settings":
            # Pagina dinamica normal (la que se pide primero, sin extension falsa).
            self._respond(200, _PAGE_BODY.encode(), cacheable=False)
            return

        if path == "/account/settings/vulnforge-wcd-test.css":
            # Vulnerable a Web Cache Deception: la ruta "estatica" devuelve
            # el MISMO contenido dinamico, Y la respuesta es cacheable.
            self._respond(200, _PAGE_BODY.encode(), cacheable=True)
            return

        if path == "/account/settings-safe":
            self._respond(200, _PAGE_BODY.encode(), cacheable=False)
            return

        if path == "/account/settings-safe/vulnforge-wcd-test.css":
            # Seguro: 404 ante la extension falsa.
            self._respond(404, b"not found", cacheable=False)
            return

        self._respond(404, b"not found", cacheable=False)

    def _respond(self, status: int, body: bytes, cacheable: bool) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        if cacheable:
            self.send_header("Cache-Control", "public, max-age=3600")
        else:
            self.send_header("Cache-Control", "no-store, private")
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


# --- Cache poisoning via unkeyed header ----------------------------------

def test_detects_cache_poisoning_via_unkeyed_header(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/home",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=_PAGE_BODY,
    )
    cp_findings = [f for f in findings if f.rule_id == "cache-poisoning-unkeyed-header"]
    assert len(cp_findings) == 1
    assert cp_findings[0].severity == "critical"
    assert cp_findings[0].confidence == "potential"


def test_no_false_positive_against_safe_unkeyed_header_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/home-safe",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=_PAGE_BODY,
    )
    assert not any(f.rule_id == "cache-poisoning-unkeyed-header" for f in findings)


# --- Web Cache Deception --------------------------------------------------

def test_detects_web_cache_deception(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/account/settings",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=_PAGE_BODY,
    )
    wcd_findings = [f for f in findings if f.rule_id == "web-cache-deception"]
    assert len(wcd_findings) == 1
    assert wcd_findings[0].severity == "high"
    assert wcd_findings[0].confidence == "potential"


def test_no_false_positive_against_safe_wcd_endpoint(lab_server):
    port = lab_server.server_address[1]
    findings = _engine().scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/account/settings-safe",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=_PAGE_BODY,
    )
    assert not any(f.rule_id == "web-cache-deception" for f in findings)


def test_cache_poisoning_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    config = ActiveScanConfig(enable_cache_poisoning=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="GET", url=f"http://127.0.0.1:{port}/home",
        request_headers={}, request_body="", baseline_status=200, baseline_response_body=_PAGE_BODY,
    )
    assert not any(f.rule_id in ("cache-poisoning-unkeyed-header", "web-cache-deception") for f in findings)
