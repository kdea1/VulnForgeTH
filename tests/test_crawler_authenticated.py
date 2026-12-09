"""Prueba de integracion: el Crawler puede rastrear un area protegida
por autenticacion si se le pasan encabezados (CrawlConfig.headers),
y sigue sin ver nada de esa area sin ellos - confirmando que no hay
regresion en el caso sin autenticacion (la mayoria de los rastreos)."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.crawler.engine import CrawlConfig, CrawlEngine
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager

_VALID_AUTH = "Bearer token-valido-de-prueba"


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = b'<html><body><a href="/panel">Panel privado</a></body></html>'
            self._respond(200, "text/html", body)
            return

        if self.path == "/panel":
            if self.headers.get("Authorization") == _VALID_AUTH:
                body = b'<html><body>Panel<a href="/panel/secreto">Secreto</a></body></html>'
                self._respond(200, "text/html", body)
            else:
                self._respond(403, "text/plain", b"forbidden")
            return

        if self.path == "/panel/secreto":
            if self.headers.get("Authorization") == _VALID_AUTH:
                self._respond(200, "text/html", b"<html><body>dato secreto</body></html>")
            else:
                self._respond(403, "text/plain", b"forbidden")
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


def _run_crawl(port: int, headers: dict) -> list:
    results = []
    config = CrawlConfig(
        start_url=f"http://127.0.0.1:{port}/", max_depth=5, max_pages=50,
        max_seconds=10.0, concurrency=2, follow_robots_sitemap=False, headers=headers,
    )
    engine = CrawlEngine(_scope_manager(), config, on_page=results.append)
    engine.start()
    deadline = time.time() + 10.0
    while engine.is_running and time.time() < deadline:
        time.sleep(0.05)
    return results


def test_crawler_reaches_protected_area_with_auth_headers(lab_server):
    port = lab_server.server_address[1]
    results = _run_crawl(port, headers={"Authorization": _VALID_AUTH})

    urls = {r.url for r in results}
    assert f"http://127.0.0.1:{port}/panel" in urls
    assert f"http://127.0.0.1:{port}/panel/secreto" in urls
    panel = next(r for r in results if r.url.endswith("/panel"))
    assert panel.status_code == 200


def test_crawler_without_auth_headers_never_sees_protected_content(lab_server):
    port = lab_server.server_address[1]
    results = _run_crawl(port, headers={})

    panel = next(r for r in results if r.url.endswith("/panel"))
    assert panel.status_code == 403
    # Sin acceso a /panel (403), nunca se descubre el enlace a /panel/secreto.
    urls = {r.url for r in results}
    assert f"http://127.0.0.1:{port}/panel/secreto" not in urls
