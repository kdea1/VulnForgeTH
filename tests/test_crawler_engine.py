"""Prueba de integracion del CrawlEngine contra un servidor de
laboratorio real: enlaces, formularios, un script JS con un endpoint
oculto, robots.txt -> sitemap, deduplicacion de contenido, y un enlace a
un host fuera de alcance que nunca debe aparecer entre lo descubierto.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.crawler.engine import CrawlConfig, CrawlEngine
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager

_SAME_BODY = (
    b"<html><body>Pagina de prueba"
    b'<form action="/submit" method="post"><input name="q"></form>'
    b"</body></html>"
)


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        entry = self.server.routes.get(self.path)  # type: ignore[attr-defined]
        if entry is None:
            self.send_response(404)
            self.end_headers()
            return
        content_type, body = entry
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    port = server.server_address[1]
    routes = {
        "/": (
            "text/html",
            (
                "<html><body>"
                '<a href="/page1">p1</a>'
                '<a href="/page2">p2</a>'
                '<a href="http://fuera-de-alcance.test/evil">ext</a>'
                '<script src="/app.js"></script>'
                "</body></html>"
            ).encode(),
        ),
        "/page1": ("text/html", _SAME_BODY),
        "/page2": ("text/html", _SAME_BODY),  # contenido identico -> duplicado
        "/app.js": ("application/javascript", b'fetch("/api/hidden");'),
        "/api/hidden": ("application/json", b'{"secreto": true}'),
        "/robots.txt": (
            "text/plain",
            f"Sitemap: http://127.0.0.1:{port}/sitemap.xml\n".encode(),
        ),
        "/sitemap.xml": ("text/xml", b"<urlset></urlset>"),
    }
    server.routes = routes  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server, port
    server.shutdown()


def _run_to_completion(engine: CrawlEngine, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    engine.start()
    while engine.is_running and time.time() < deadline:
        time.sleep(0.05)
    assert not engine.is_running, "el rastreo de un sitio pequeno deberia terminar solo"


def _scope_manager_for(port: int) -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def test_crawler_discovers_pages_forms_and_js_endpoints(lab_server):
    _server, port = lab_server
    start_url = f"http://127.0.0.1:{port}/"
    results = []
    config = CrawlConfig(start_url=start_url, max_depth=3, max_pages=50, max_seconds=20, concurrency=2)
    engine = CrawlEngine(_scope_manager_for(port), config, on_page=results.append)
    _run_to_completion(engine)

    urls = {r.url for r in results}
    assert start_url in urls
    assert f"http://127.0.0.1:{port}/page1" in urls
    assert f"http://127.0.0.1:{port}/page2" in urls
    assert f"http://127.0.0.1:{port}/app.js" in urls
    assert f"http://127.0.0.1:{port}/api/hidden" in urls  # descubierto via heuristica JS
    assert f"http://127.0.0.1:{port}/sitemap.xml" in urls  # descubierto via robots.txt


def test_crawler_results_carry_full_response_for_scanning(lab_server):
    # Lo que descubre el Crawler se suma despues al HTTP History (ver
    # CrawlerPanel._on_page_discovered) para que los escaneres existentes
    # lo analicen sin tener que leer CrawledPage por separado; para eso
    # CrawledPageResult tiene que traer la respuesta completa, no solo el
    # resumen (titulo/estado/parametros).
    _server, port = lab_server
    start_url = f"http://127.0.0.1:{port}/"
    results = []
    config = CrawlConfig(start_url=start_url, max_depth=0, max_pages=1, max_seconds=20, follow_robots_sitemap=False)
    engine = CrawlEngine(_scope_manager_for(port), config, on_page=results.append)
    _run_to_completion(engine)

    assert len(results) == 1
    root = results[0]
    assert root.response_headers  # al menos Content-Type vino del servidor real
    assert "html" in root.response_headers.get("content-type", "").lower()
    assert "<a href=" in root.response_body
    assert root.response_size > 0
    assert root.duration_ms >= 0


def test_crawler_never_follows_out_of_scope_link(lab_server):
    _server, port = lab_server
    start_url = f"http://127.0.0.1:{port}/"
    results = []
    config = CrawlConfig(start_url=start_url, max_depth=3, max_pages=50, max_seconds=20, concurrency=2)
    engine = CrawlEngine(_scope_manager_for(port), config, on_page=results.append)
    _run_to_completion(engine)

    urls = {r.url for r in results}
    assert not any("fuera-de-alcance.test" in u for u in urls)


def test_crawler_detects_duplicate_content(lab_server):
    _server, port = lab_server
    start_url = f"http://127.0.0.1:{port}/"
    results = []
    config = CrawlConfig(start_url=start_url, max_depth=3, max_pages=50, max_seconds=20, concurrency=2)
    engine = CrawlEngine(_scope_manager_for(port), config, on_page=results.append)
    _run_to_completion(engine)

    page1 = next(r for r in results if r.url.endswith("/page1"))
    page2 = next(r for r in results if r.url.endswith("/page2"))
    # /page1 y /page2 se procesan en la misma oleada concurrente (ambas
    # hijas de "/" con concurrency=2), asi que el orden de llegada no esta
    # garantizado: lo que se prueba es que exactamente una de las dos
    # quede marcada como duplicado del contenido de la otra.
    assert {page1.is_duplicate, page2.is_duplicate} == {True, False}


def test_crawler_respects_max_depth(lab_server):
    _server, port = lab_server
    start_url = f"http://127.0.0.1:{port}/"
    results = []
    config = CrawlConfig(start_url=start_url, max_depth=0, max_pages=50, max_seconds=20, concurrency=2)
    engine = CrawlEngine(_scope_manager_for(port), config, on_page=results.append, verify_tls=True)
    # follow_robots_sitemap sigue activo por defecto; lo desactivamos para
    # aislar estrictamente el efecto de max_depth sobre los enlaces de la pagina.
    config.follow_robots_sitemap = False
    _run_to_completion(engine)

    urls = {r.url for r in results}
    assert urls == {start_url}  # profundidad 0: no se sigue ningun enlace


def test_crawler_respects_max_pages(lab_server):
    _server, port = lab_server
    start_url = f"http://127.0.0.1:{port}/"
    results = []
    config = CrawlConfig(
        start_url=start_url, max_depth=5, max_pages=1, max_seconds=20, concurrency=2,
        follow_robots_sitemap=False,
    )
    engine = CrawlEngine(_scope_manager_for(port), config, on_page=results.append)
    _run_to_completion(engine)

    assert len(results) == 1
