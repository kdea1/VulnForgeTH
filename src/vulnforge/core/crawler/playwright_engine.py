"""Motor de rastreo basado en un navegador real (Playwright + Chromium
headless), que SI ejecuta JavaScript - a diferencia de `core.crawler.engine`
(httpx puro, solo ve el HTML inicial). Resuelve el gap mas grande frente a
Burp/Caido para SPAs modernas: enlaces y endpoints que una app React/Vue/etc.
agrega al DOM o llama via fetch() despues de cargar nunca aparecen en el
HTML que devuelve el servidor, asi que el crawler HTTP simplemente no los
ve.

Reusa los mismos tipos que el crawler HTTP (`CrawledPageResult`, `OnPage`,
`CrawlConfig`, `normalize_url`) para que el panel pueda intercambiar motores
sin cambiar el resto del cableado (historial, escaneres).

Seguridad: el alcance se aplica en DOS lugares, no solo al encolar la
siguiente pagina a visitar (igual que el crawler HTTP):
  - Antes de `page.goto(url)`.
  - Via `page.route("**/*", ...)`, que intercepta y ABORTA cualquier
    solicitud de red que el navegador intente por su cuenta mientras
    renderiza (imagenes, XHR, fetch, websockets, recursos de terceros,
    etc.) si el host no esta permitido por el alcance del proyecto. Sin
    esto, un script de la propia pagina podria hacer que el navegador
    contacte hosts fuera de alcance que el BFS nunca aprobo.

Si Playwright no esta instalado, o esta instalado pero no se ejecuto
`playwright install chromium`, este motor lo reporta en `startup_error`
en vez de fallar en silencio o simular un resultado - ver `is_available()`.
"""
from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urljoin, urlsplit

from vulnforge.core.crawler.engine import CrawlConfig, CrawledPageResult, OnPage, normalize_url
from vulnforge.core.scope_manager import ScopeManager

_QueueItem = tuple[str, int, str, str]


def _extension_of(url: str) -> str:
    last_segment = urlsplit(url).path.rsplit("/", 1)[-1]
    if "." not in last_segment:
        return ""
    return "." + last_segment.rsplit(".", 1)[-1].lower()


@dataclass
class PlaywrightAvailability:
    available: bool
    reason: str = ""


def is_available() -> PlaywrightAvailability:
    """Comprueba, SIN lanzar un navegador, si Playwright esta usable: el
    paquete de Python instalado Y al menos un binario de Chromium
    descargado. El panel usa esto para avisar antes de arrancar un
    rastreo, en vez de que falle a mitad de camino.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return PlaywrightAvailability(
            False, "El paquete 'playwright' no esta instalado (pip install playwright)."
        )
    try:
        with sync_playwright() as pw:
            pw.chromium.executable_path  # fuerza a resolver la ruta del binario
    except Exception as exc:
        return PlaywrightAvailability(
            False,
            f"Playwright esta instalado pero no hay un navegador descargado "
            f"(ejecuta: playwright install chromium). Detalle: {exc}",
        )
    return PlaywrightAvailability(True)


class PlaywrightCrawlEngine:
    """Misma interfaz publica que `core.crawler.engine.CrawlEngine`
    (start/stop/is_running/pages_done) para que el panel la use de forma
    intercambiable.
    """

    def __init__(self, scope_manager: ScopeManager, config: CrawlConfig, on_page: OnPage):
        self.scope_manager = scope_manager
        self.config = config
        self.on_page = on_page

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._content_hash_lock = threading.Lock()
        self._content_hashes: dict[str, str] = {}
        self.pages_done = 0
        self.startup_error: str = ""

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self.pages_done = 0
        self._content_hashes = {}
        self.startup_error = ""
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=20)
        self._thread = None

    # ------------------------------------------------------------------
    def _run(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.startup_error = "El paquete 'playwright' no esta instalado (pip install playwright)."
            return

        start_time = time.time()
        visited: set[str] = {normalize_url(self.config.start_url)}
        frontier: list[_QueueItem] = [(self.config.start_url, 0, "", "seed")]

        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                try:
                    context = browser.new_context(
                        ignore_https_errors=True, extra_http_headers=self.config.headers or None
                    )
                    page = context.new_page()
                    page.route("**/*", self._route_handler)

                    while frontier:
                        if self._stop_event.is_set():
                            return
                        if time.time() - start_time > self.config.max_seconds:
                            return
                        if self.pages_done >= self.config.max_pages:
                            return

                        url, depth, parent_url, via = frontier.pop(0)
                        if not self.scope_manager.check(url).allowed:
                            continue

                        result, raw_links = self._visit(page, url, depth, parent_url, via)
                        if result is not None:
                            self.pages_done += 1
                            self._report(result)

                        for absolute_url, link_depth, link_parent, link_via in raw_links:
                            if link_depth > self.config.max_depth:
                                continue
                            if _extension_of(absolute_url) in self.config.excluded_extensions:
                                continue
                            normalized = normalize_url(absolute_url)
                            if normalized in visited:
                                continue
                            visited.add(normalized)
                            if not self.scope_manager.check(absolute_url).allowed:
                                continue
                            frontier.append((absolute_url, link_depth, link_parent, link_via))
                finally:
                    browser.close()
        except Exception as exc:  # pragma: no cover - red de seguridad para no tumbar el hilo
            self.startup_error = f"Error ejecutando el navegador real: {exc}"

    def _route_handler(self, route, request) -> None:
        if not self.scope_manager.check(request.url).allowed:
            route.abort()
            return
        route.continue_()

    def _visit(
        self, page, url: str, depth: int, parent_url: str, via: str
    ) -> tuple[CrawledPageResult | None, list[_QueueItem]]:
        start = time.perf_counter()
        try:
            response = page.goto(url, wait_until="networkidle", timeout=15000)
        except Exception as exc:
            result = CrawledPageResult(
                url=url, method="GET", status_code=None, content_type="", title="",
                depth=depth, parent_url=parent_url, discovered_via=via, content_hash="",
                is_duplicate=False, params=[], forms=[], error=str(exc),
            )
            return result, []

        duration_ms = (time.perf_counter() - start) * 1000.0
        status_code = response.status if response is not None else None
        content_type = response.headers.get("content-type", "") if response is not None else ""
        body = page.content()  # el DOM ya renderizado por JS, no el HTML que mando el servidor
        content_hash = hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest() if body else ""

        is_duplicate = False
        if content_hash:
            with self._content_hash_lock:
                if content_hash in self._content_hashes:
                    is_duplicate = True
                else:
                    self._content_hashes[content_hash] = url

        title = ""
        raw_links: list[_QueueItem] = []
        if not is_duplicate:
            title = page.title()
            try:
                hrefs = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.getAttribute('href'))"
                )
            except Exception:
                hrefs = []
            for href in hrefs:
                if href:
                    raw_links.append((urljoin(url, href), depth + 1, url, "link-js"))

        params: list[dict] = [{"name": k, "source": "query"} for k, _ in parse_qsl(urlsplit(url).query)]

        result = CrawledPageResult(
            url=url, method="GET", status_code=status_code, content_type=content_type,
            title=title, depth=depth, parent_url=parent_url, discovered_via=via,
            content_hash=content_hash, is_duplicate=is_duplicate, params=params, forms=[],
            response_headers=dict(response.headers) if response is not None else {},
            response_body=body if not is_duplicate else "",
            response_size=len(body.encode("utf-8", "ignore")), duration_ms=duration_ms,
        )
        return result, raw_links

    def _report(self, result: CrawledPageResult) -> None:
        try:
            self.on_page(result)
        except Exception:  # pragma: no cover - red de seguridad para no tumbar el hilo
            pass
