"""Prueba de integracion REAL (lanza un Chromium headless de verdad) del
motor de rastreo con Playwright: confirma que descubre un enlace que solo
existe despues de ejecutar JavaScript (algo que el crawler HTTP normal
nunca veria, verificado aqui mismo como control), y que el alcance se
aplica tambien a las solicitudes que el propio navegador hace por su
cuenta (fetch/XHR) mientras renderiza, no solo a las paginas que el BFS
decide visitar.

Se salta automaticamente (no se simula nada) si Playwright no esta
instalado o si no se ejecuto `playwright install chromium` en este
entorno.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.crawler.engine import CrawlConfig, CrawlEngine
from vulnforge.core.crawler.playwright_engine import PlaywrightCrawlEngine, is_available
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager

_availability = is_available()
pytestmark = pytest.mark.skipif(
    not _availability.available,
    reason=f"Playwright/Chromium no disponible en este entorno: {_availability.reason}",
)

_OUT_OF_SCOPE_HITS = {"count": 0}


class _SpaHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/":
            out_port = self.server.out_of_scope_port
            body = (
                "<!doctype html><html><body>"
                "<div id=\"root\"></div>"
                "<script>"
                "document.getElementById('root').innerHTML = '<a href=\"/secret-page\">secreto</a>';"
                "fetch('/api/data').catch(function() {});"
                f"fetch('http://localhost:{out_port}/leak').catch(function() {{}});"
                "</script>"
                "</body></html>"
            ).encode()
            self._respond(200, "text/html", body)
            return
        if self.path == "/secret-page":
            self._respond(200, "text/html", b"<html><title>Pagina secreta</title><body>ok</body></html>")
            return
        if self.path == "/api/data":
            self._respond(200, "application/json", b'{"ok": true}')
            return
        self._respond(404, "text/plain", b"not found")

    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _OutOfScopeHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        _OUT_OF_SCOPE_HITS["count"] += 1
        self._respond(200, "text/plain", b"nunca deberias ver esto")

    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def out_of_scope_server():
    _OUT_OF_SCOPE_HITS["count"] = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OutOfScopeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def spa_server(out_of_scope_server):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SpaHandler)
    server.out_of_scope_port = out_of_scope_server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def test_http_crawler_never_sees_the_js_only_link(spa_server):
    # Control: el crawler HTTP normal (sin ejecutar JS) solo ve el HTML
    # inicial tal como lo manda el servidor, que no contiene ningun
    # <a href> (el enlace lo agrega el script despues de cargar). Esto
    # confirma que el gap que soluciona Playwright es real, no que la
    # pagina de prueba esta mal armada.
    port = spa_server.server_address[1]
    pages = []
    config = CrawlConfig(
        start_url=f"http://127.0.0.1:{port}/", max_pages=10, max_seconds=15, follow_robots_sitemap=False
    )
    engine = CrawlEngine(_scope_manager(), config, on_page=pages.append)
    engine.start()
    deadline = time.time() + 10
    while engine.is_running and time.time() < deadline:
        time.sleep(0.1)
    engine.stop()

    urls = {p.url for p in pages}
    assert not any("/secret-page" in u for u in urls)


def test_playwright_crawler_discovers_the_js_only_link_and_enforces_scope(spa_server, out_of_scope_server):
    port = spa_server.server_address[1]
    pages = []
    config = CrawlConfig(
        start_url=f"http://127.0.0.1:{port}/", max_pages=10, max_seconds=30, follow_robots_sitemap=False
    )
    engine = PlaywrightCrawlEngine(_scope_manager(), config, on_page=pages.append)
    engine.start()

    deadline = time.time() + 30
    while engine.is_running and time.time() < deadline:
        time.sleep(0.2)
    engine.stop()

    assert engine.startup_error == "", engine.startup_error
    urls = {p.url for p in pages}
    assert any(u.endswith("/secret-page") for u in urls), f"URLs descubiertas: {urls}"

    secret_pages = [p for p in pages if p.url.endswith("/secret-page")]
    assert secret_pages[0].title == "Pagina secreta"

    # El script de la pagina intento llegar a localhost:<puerto fuera de
    # alcance>/leak via fetch(), pero "localhost" no coincide con la
    # unica regla ALLOW del proyecto ("127.0.0.1") - el route handler debe
    # haberlo abortado antes de que llegara a la red real.
    assert _OUT_OF_SCOPE_HITS["count"] == 0
