"""Motor de rastreo (crawler): descubre paginas, formularios, parametros
y endpoints de JS dentro del alcance autorizado del proyecto.

Estrategia: BFS por oleadas. En cada oleada se procesan hasta
`concurrency` URLs en paralelo (hilos), y los enlaces que descubren se
filtran (extension excluida, ya visitado, fuera de alcance) en el hilo
principal antes de pasar a la siguiente oleada. Esto evita necesitar
locks para la deduplicacion y el filtrado de alcance, que son las partes
mas delicadas de seguridad.

Ninguna URL se contacta sin que `ScopeManager.check()` la haya aprobado
primero (se comprueba tanto antes de encolar como otra vez, en defensa
en profundidad, justo antes de la solicitud real).
"""
from __future__ import annotations

import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from vulnforge.core.crawler.html_parser import parse_html
from vulnforge.core.crawler.js_scanner import extract_endpoints_from_js
from vulnforge.core.scope_manager import ScopeManager

DEFAULT_EXCLUDED_EXTENSIONS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".css", ".mp4", ".mp3", ".pdf", ".zip", ".map",
    }
)


@dataclass
class CrawlConfig:
    start_url: str
    max_depth: int = 3
    max_pages: int = 200
    max_seconds: float = 120.0
    concurrency: int = 4
    follow_robots_sitemap: bool = True
    excluded_extensions: frozenset[str] = field(default_factory=lambda: DEFAULT_EXCLUDED_EXTENSIONS)
    # Encabezados (tipicamente Authorization/Cookie de un AuthProfile ya
    # guardado) enviados en CADA solicitud del rastreo. Sin esto, el
    # crawler solo puede mapear la superficie PUBLICA de un sitio - en
    # cualquier app real con login (la gran mayoria del area de ataque
    # interesante: paneles de usuario, APIs internas, funcionalidad de
    # admin) queda completamente ciego a esas rutas.
    headers: dict = field(default_factory=dict)


@dataclass
class CrawledPageResult:
    url: str
    method: str
    status_code: int | None
    content_type: str
    title: str
    depth: int
    parent_url: str
    discovered_via: str
    content_hash: str
    is_duplicate: bool
    params: list
    forms: list
    error: str = ""
    # Guardados ademas para que lo que descubre el Crawler se pueda sumar
    # al HTTP History (ver ProjectManager.record_transaction) y quede
    # disponible para TODOS los escaneres existentes (pasivo, activo, API,
    # JS, reglas personalizadas) sin que cada uno tenga que aprender a leer
    # CrawledPage por separado.
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    response_size: int = 0
    duration_ms: float = 0.0


OnPage = Callable[[CrawledPageResult], None]

_QueueItem = tuple[str, int, str, str]  # url, depth, parent_url, discovered_via


def normalize_url(url: str) -> str:
    """Normaliza para deduplicar: quita el fragmento, conserva query/orden."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _looks_textual(response: httpx.Response) -> bool:
    ctype = response.headers.get("content-type", "")
    return any(token in ctype.lower() for token in ("html", "javascript", "json", "text", "xml"))


def _extension_of(url: str) -> str:
    last_segment = urlsplit(url).path.rsplit("/", 1)[-1]
    if "." not in last_segment:
        return ""
    return "." + last_segment.rsplit(".", 1)[-1].lower()


class CrawlEngine:
    def __init__(
        self,
        scope_manager: ScopeManager,
        config: CrawlConfig,
        on_page: OnPage,
        verify_tls: bool = True,
    ):
        self.scope_manager = scope_manager
        self.config = config
        self.on_page = on_page
        self.verify_tls = verify_tls

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._content_hash_lock = threading.Lock()
        self._content_hashes: dict[str, str] = {}
        self.pages_done = 0

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self.pages_done = 0
        self._content_hashes = {}
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None

    # ------------------------------------------------------------------
    def _run(self) -> None:
        start_time = time.time()
        visited: set[str] = {normalize_url(self.config.start_url)}
        frontier: list[_QueueItem] = [(self.config.start_url, 0, "", "seed")]

        with httpx.Client(verify=self.verify_tls, follow_redirects=False, timeout=15.0) as client:
            if self.config.follow_robots_sitemap:
                frontier.extend(self._discover_from_robots(client, visited))

            while frontier:
                if self._stop_event.is_set():
                    return
                if time.time() - start_time > self.config.max_seconds:
                    return
                remaining_budget = self.config.max_pages - self.pages_done
                if remaining_budget <= 0:
                    return

                batch_size = max(1, min(self.config.concurrency, remaining_budget, len(frontier)))
                batch, frontier = frontier[:batch_size], frontier[batch_size:]

                discovered_links: list[_QueueItem] = []
                with ThreadPoolExecutor(max_workers=max(1, self.config.concurrency)) as executor:
                    futures = [executor.submit(self._fetch_one, client, *item) for item in batch]
                    for future in as_completed(futures):
                        result, raw_links = future.result()
                        if self._stop_event.is_set():
                            continue
                        if result is not None:
                            self.pages_done += 1
                            self._report(result)
                        discovered_links.extend(raw_links)

                for absolute_url, depth, parent_url, via in discovered_links:
                    if depth > self.config.max_depth:
                        continue
                    if _extension_of(absolute_url) in self.config.excluded_extensions:
                        continue
                    normalized = normalize_url(absolute_url)
                    if normalized in visited:
                        continue  # corta ciclos y duplicados
                    visited.add(normalized)
                    if not self.scope_manager.check(absolute_url).allowed:
                        continue
                    frontier.append((absolute_url, depth, parent_url, via))

    def _discover_from_robots(self, client: httpx.Client, visited: set[str]) -> list[_QueueItem]:
        base = urlsplit(self.config.start_url)
        robots_url = urlunsplit((base.scheme, base.netloc, "/robots.txt", "", ""))
        if not self.scope_manager.check(robots_url).allowed:
            return []
        try:
            response = client.get(robots_url, headers=self.config.headers)
        except httpx.HTTPError:
            return []
        if response.status_code != 200:
            return []

        found: list[_QueueItem] = []
        for line in response.text.splitlines():
            line = line.strip()
            if not line.lower().startswith("sitemap:"):
                continue
            sitemap_url = line.split(":", 1)[1].strip()
            normalized = normalize_url(sitemap_url)
            if normalized in visited or not self.scope_manager.check(sitemap_url).allowed:
                continue
            visited.add(normalized)
            found.append((sitemap_url, 0, robots_url, "sitemap"))
        return found

    def _fetch_one(
        self, client: httpx.Client, url: str, depth: int, parent_url: str, via: str
    ) -> tuple[CrawledPageResult | None, list[_QueueItem]]:
        # Defensa en profundidad: el alcance ya se validó antes de encolar, pero
        # se repite aqui, justo antes de la solicitud real de red.
        if not self.scope_manager.check(url).allowed:
            return None, []

        start = time.perf_counter()
        try:
            response = client.get(url, headers=self.config.headers)
        except httpx.HTTPError as exc:
            result = CrawledPageResult(
                url=url, method="GET", status_code=None, content_type="", title="",
                depth=depth, parent_url=parent_url, discovered_via=via, content_hash="",
                is_duplicate=False, params=[], forms=[], error=str(exc),
            )
            return result, []

        duration_ms = (time.perf_counter() - start) * 1000.0
        content_type = response.headers.get("content-type", "")
        body = response.text if _looks_textual(response) else ""
        content_hash = hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest() if body else ""

        is_duplicate = False
        if content_hash:
            with self._content_hash_lock:
                if content_hash in self._content_hashes:
                    is_duplicate = True
                else:
                    self._content_hashes[content_hash] = url

        params: list[dict] = [{"name": k, "source": "query"} for k, _ in parse_qsl(urlsplit(url).query)]
        title = ""
        forms: list[dict] = []
        raw_links: list[_QueueItem] = []

        if "html" in content_type.lower() and body and not is_duplicate:
            page = parse_html(body)
            title = page.title.strip()
            forms = page.forms
            for href in page.links:
                raw_links.append((urljoin(url, href), depth + 1, url, "link"))
            for src in page.scripts:
                raw_links.append((urljoin(url, src), depth + 1, url, "script"))
        elif "javascript" in content_type.lower() and body:
            for endpoint in extract_endpoints_from_js(body):
                raw_links.append((urljoin(url, endpoint), depth + 1, url, "js-endpoint"))

        for form in forms:
            for field_name in form.get("fields", []):
                params.append({"name": field_name, "source": f"form:{form.get('method', 'GET')}"})

        result = CrawledPageResult(
            url=url, method="GET", status_code=response.status_code, content_type=content_type,
            title=title, depth=depth, parent_url=parent_url, discovered_via=via,
            content_hash=content_hash, is_duplicate=is_duplicate, params=params, forms=forms,
            response_headers=dict(response.headers), response_body=body,
            response_size=len(response.content), duration_ms=duration_ms,
        )
        return result, raw_links

    def _report(self, result: CrawledPageResult) -> None:
        try:
            self.on_page(result)
        except Exception:  # pragma: no cover - red de seguridad para no tumbar el hilo
            pass
