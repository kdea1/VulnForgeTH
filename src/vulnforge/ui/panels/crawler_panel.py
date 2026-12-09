"""Panel Crawler: descubrimiento de la superficie de ataque.

Arranca/detiene core.crawler.engine.CrawlEngine y representa lo
descubierto como un arbol (QTreeWidget): cada nodo es una pagina,
formulario-fuente, script o entrada de sitemap, y sus hijos son los
recursos descubiertos a partir de ella. Es una representacion en arbol
de lo que realmente es un arbol de descubrimiento (no se vuelve a
encolar una URL ya visitada), no un grafo general.
"""
from __future__ import annotations

from PySide6.QtCore import QObject, QThread, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.crawler.engine import CrawlConfig, CrawledPageResult, CrawlEngine
from vulnforge.core.crawler.playwright_engine import PlaywrightCrawlEngine, is_available
from vulnforge.core.project_manager import OpenProject
from vulnforge.ui.theme import SEVERITY_COLORS
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.status_colors import status_color as _status_color
from vulnforge.ui.widgets.status_colors import status_pill_style as _status_pill_style


class _ScanDiscoveredWorker(QThread):
    """Corre los escaneres no destructivos (pasivo, API, JS, reglas
    personalizadas) sobre todo el HTTP History - incluida la superficie
    que acaba de sumar el Crawler. El escaneo ACTIVO (SQLi/XSS/etc, que
    envia solicitudes de prueba reales) queda aparte a proposito: tiene
    su propia confirmacion en el panel Vulnerabilidades por ser mas
    invasivo, y no se dispara desde aqui sin que el usuario lo pida
    explicitamente en ese panel.
    """

    finished_ok = Signal(dict, list)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, parent=None):
        super().__init__(parent)
        self.project = project

    def run(self) -> None:
        try:
            pasivo_total, pasivo_errors = self.project.scan_history_passively()
            totals = {
                "pasivo": pasivo_total,
                "API (claves sensibles)": self.project.scan_history_for_api_findings(),
                "JS (client-side intelligence)": self.project.scan_history_for_js_secrets(),
                "reglas personalizadas": self.project.scan_history_custom_rules(),
            }
            self.finished_ok.emit(totals, pasivo_errors)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class _CrawlerBridge(QObject):
    """Ver _ProxyBridge en proxy_panel.py: el motor del crawler llama a
    `emit_page` desde hilos trabajadores (ThreadPoolExecutor), nunca
    desde el hilo de Qt. Emitir una Signal es la forma segura de
    cruzar ese limite.
    """

    page_discovered = Signal(object)

    def emit_page(self, result: CrawledPageResult) -> None:
        self.page_discovered.emit(result)


class CrawlerPanel(QWidget):
    def __init__(self, on_transaction_saved):
        super().__init__()
        self.project: OpenProject | None = None
        self.on_transaction_saved = on_transaction_saved
        self.engine: CrawlEngine | PlaywrightCrawlEngine | None = None
        self._playwright_watch_timer: QTimer | None = None
        self._tree_items: dict[str, QTreeWidgetItem] = {}
        self._page_data: dict[int, CrawledPageResult] = {}
        self._scan_worker: _ScanDiscoveredWorker | None = None
        self._pages_count = 0
        self._duplicates_count = 0
        self._forms_count = 0

        self._bridge = _CrawlerBridge()
        self._bridge.page_discovered.connect(self._on_page_discovered)

        layout = QVBoxLayout(self)
        title = QLabel("Crawler - Superficie de ataque")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel(
            "Abre un proyecto con reglas de alcance ALLOW antes de rastrear."
        )
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        control_card, control_layout = _card("Control del rastreo")
        control_row = QHBoxLayout()
        self.start_url_input = QLineEdit()
        self.start_url_input.setPlaceholderText("https://objetivo-autorizado.test/")
        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(0, 10)
        self.depth_spin.setValue(3)
        self.pages_spin = QSpinBox()
        self.pages_spin.setRange(1, 5000)
        self.pages_spin.setValue(200)
        self.seconds_spin = QDoubleSpinBox()
        self.seconds_spin.setRange(5, 3600)
        self.seconds_spin.setValue(120)
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(1, 16)
        self.concurrency_spin.setValue(4)
        self.playwright_checkbox = QCheckBox("Navegador real (Playwright, ejecuta JS)")
        self.playwright_checkbox.setToolTip(
            "El crawler normal solo ve el HTML inicial. Con esto se abre un "
            "Chromium headless real que ejecuta el JavaScript de la pagina "
            "antes de buscar enlaces, igual que lo veria un usuario. Requiere "
            "haber instalado antes: pip install playwright && "
            "playwright install chromium"
        )
        self.start_btn = QPushButton("Iniciar rastreo")
        self.start_btn.clicked.connect(self._toggle_crawl)
        self.status_label = QLabel("Detenido")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))

        # URL + boton en una fila, limites en otra: todo en una sola fila
        # forzaba ~1180px de ancho minimo en el panel.
        control_row.addWidget(QLabel("URL inicial:"))
        control_row.addWidget(self.start_url_input, stretch=1)
        control_row.addWidget(self.start_btn)
        control_layout.addLayout(control_row)

        limits_row = QHBoxLayout()
        limits_row.addWidget(QLabel("Prof.:"))
        limits_row.addWidget(self.depth_spin)
        limits_row.addWidget(QLabel("Max paginas:"))
        limits_row.addWidget(self.pages_spin)
        limits_row.addWidget(QLabel("Max seg:"))
        limits_row.addWidget(self.seconds_spin)
        limits_row.addWidget(QLabel("Concurrencia:"))
        limits_row.addWidget(self.concurrency_spin)
        limits_row.addWidget(self.playwright_checkbox)
        limits_row.addWidget(QLabel("Autenticacion:"))
        self.auth_profile_combo = QComboBox()
        self.auth_profile_combo.setToolTip(
            "Encabezados de un perfil ya guardado en Autenticacion (ej. Authorization/Cookie), "
            "enviados en CADA solicitud del rastreo. Sin esto, el crawler solo mapea la "
            "superficie publica del sitio - nunca ve areas que requieren haber iniciado sesion."
        )
        self.auth_profile_combo.addItem("Sin autenticacion", None)
        limits_row.addWidget(self.auth_profile_combo)
        limits_row.addStretch(1)
        control_layout.addLayout(limits_row)
        control_layout.addWidget(self.status_label)

        self.summary_label = QLabel("Paginas: 0   Duplicados: 0   Formularios: 0")
        self.summary_label.setObjectName("CardCaption")
        control_layout.addWidget(self.summary_label)
        layout.addWidget(control_card)

        scan_card, scan_layout = _card("Escanear lo descubierto")
        scan_row = QHBoxLayout()
        self.scan_discovered_btn = QPushButton("Escanear lo descubierto (pasivo + API + JS + reglas)")
        self.scan_discovered_btn.setToolTip(
            "Corre los escaneres no destructivos sobre todo el HTTP History "
            "(incluye lo que encontro el Crawler). El escaneo activo "
            "(SQLi/XSS/etc.) se dispara aparte, desde Vulnerabilidades."
        )
        self.scan_discovered_btn.clicked.connect(self._run_scan_discovered)
        scan_row.addWidget(self.scan_discovered_btn)
        scan_row.addStretch(1)
        scan_layout.addLayout(scan_row)
        self.scan_status_label = QLabel("")
        self.scan_status_label.setObjectName("CardCaption")
        scan_layout.addWidget(self.scan_status_label)
        layout.addWidget(scan_card)

        surface_card, surface_layout = _card("Superficie descubierta")
        splitter = QSplitter()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["URL descubierta", "Estado", "Via"])
        self.tree.setAlternatingRowColors(True)
        self.tree.itemSelectionChanged.connect(self._show_selected_detail)
        splitter.addWidget(self.tree)

        self.detail_view = QPlainTextEdit()
        self.detail_view.setReadOnly(True)
        splitter.addWidget(self.detail_view)
        surface_layout.addWidget(splitter, stretch=1)
        layout.addWidget(surface_card, stretch=1)

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        if self.engine is not None and self.engine.is_running:
            self._stop_crawl()
        self.project = project
        self._reload_persisted_pages()
        self._reload_auth_profiles()
        self._update_enabled_state()

    def _reload_auth_profiles(self) -> None:
        self.auth_profile_combo.clear()
        self.auth_profile_combo.addItem("Sin autenticacion", None)
        if self.project is None:
            return
        for profile in self.project.list_auth_profiles():
            self.auth_profile_combo.addItem(profile.name, profile.id)

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.start_btn.setEnabled(enabled)
        self.scan_discovered_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    # --- Escanear lo descubierto -----------------------------------------
    def _run_scan_discovered(self) -> None:
        if self.project is None:
            return
        self.scan_discovered_btn.setEnabled(False)
        self.scan_status_label.setText("Escaneando...")
        self._scan_worker = _ScanDiscoveredWorker(self.project)
        self._scan_worker.finished_ok.connect(self._on_scan_discovered_done)
        self._scan_worker.finished_error.connect(self._on_scan_discovered_error)
        self._scan_worker.start()

    def _on_scan_discovered_done(self, totals: dict, errors: list) -> None:
        self.scan_discovered_btn.setEnabled(True)
        total = sum(totals.values())
        detail = ", ".join(f"{k}: {v}" for k, v in totals.items())
        message = f"Listo: {total} hallazgo(s) en total ({detail})."
        if errors:
            message += f" {len(errors)} transaccion(es) no se pudieron escanear."
        self.scan_status_label.setText(message)

    def _on_scan_discovered_error(self, message: str) -> None:
        self.scan_discovered_btn.setEnabled(True)
        self.scan_status_label.setText("")
        QMessageBox.warning(self, "Error en el escaneo", message)

    def _reload_persisted_pages(self) -> None:
        self.tree.clear()
        self._tree_items.clear()
        self._page_data.clear()
        self._pages_count = 0
        self._duplicates_count = 0
        self._forms_count = 0
        self._update_summary_label()
        if self.project is None:
            return
        for page in self.project.list_crawled_pages():
            result = CrawledPageResult(
                url=page.url, method=page.method, status_code=page.status_code,
                content_type=page.content_type, title=page.title, depth=page.depth,
                parent_url=page.parent_url, discovered_via=page.discovered_via,
                content_hash=page.content_hash, is_duplicate=page.is_duplicate,
                params=page.params, forms=page.forms, error=page.error,
            )
            self._add_tree_node(result, persist=False)

    # --- Start/stop -----------------------------------------------------
    def _toggle_crawl(self) -> None:
        if self.engine is not None and self.engine.is_running:
            self._stop_crawl()
        else:
            self._start_crawl()

    def _start_crawl(self) -> None:
        if self.project is None:
            return
        start_url = self.start_url_input.text().strip()
        if not start_url:
            QMessageBox.warning(self, "URL requerida", "Ingresa la URL inicial del rastreo.")
            return

        scope_manager = self.project.scope_manager()
        decision = scope_manager.check(start_url)
        if not decision.allowed:
            QMessageBox.warning(self, "Fuera de alcance", decision.reason)
            return

        auth_profile_id = self.auth_profile_combo.currentData()
        headers = {}
        if auth_profile_id is not None:
            profile = next((p for p in self.project.list_auth_profiles() if p.id == auth_profile_id), None)
            headers = profile.headers if profile is not None else {}

        config = CrawlConfig(
            start_url=start_url,
            max_depth=self.depth_spin.value(),
            max_pages=self.pages_spin.value(),
            max_seconds=self.seconds_spin.value(),
            concurrency=self.concurrency_spin.value(),
            headers=headers,
        )

        use_playwright = self.playwright_checkbox.isChecked()
        if use_playwright:
            availability = is_available()
            if not availability.available:
                QMessageBox.warning(self, "Navegador real no disponible", availability.reason)
                return
            self.engine = PlaywrightCrawlEngine(scope_manager, config, on_page=self._bridge.emit_page)
        else:
            self.engine = CrawlEngine(scope_manager, config, on_page=self._bridge.emit_page)

        self.engine.start()
        self.start_btn.setText("Detener rastreo")
        motor = "navegador real (Playwright)" if use_playwright else "HTTP"
        self.status_label.setText(f"Rastreando desde {start_url} (motor: {motor})...")
        self.status_label.setStyleSheet(_status_pill_style("#4caf50"))
        if use_playwright:
            self._playwright_watch_timer = QTimer(self)
            self._playwright_watch_timer.setInterval(500)
            self._playwright_watch_timer.timeout.connect(self._watch_playwright_engine)
            self._playwright_watch_timer.start()

    def _watch_playwright_engine(self) -> None:
        engine = self.engine
        if engine is None or engine.is_running:
            return
        self._playwright_watch_timer.stop()
        error = getattr(engine, "startup_error", "")
        if error:
            self.status_label.setText("Error en el rastreo con navegador real.")
            self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))
            QMessageBox.warning(self, "Error en el rastreo con navegador real", error)
        else:
            self.status_label.setText(f"Rastreo completo: {engine.pages_done} pagina(s).")
            self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["informational"]))
        self.start_btn.setText("Iniciar rastreo")

    def _stop_crawl(self) -> None:
        if self._playwright_watch_timer is not None:
            self._playwright_watch_timer.stop()
        if self.engine is not None:
            self.engine.stop()
        self.start_btn.setText("Iniciar rastreo")
        self.status_label.setText("Detenido")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))

    # --- Resultados -------------------------------------------------------
    def _on_page_discovered(self, result: CrawledPageResult) -> None:
        if self.project is not None:
            self.project.record_crawled_page(
                url=result.url, method=result.method, status_code=result.status_code,
                content_type=result.content_type, title=result.title, depth=result.depth,
                parent_url=result.parent_url, discovered_via=result.discovered_via,
                content_hash=result.content_hash, is_duplicate=result.is_duplicate,
                params=result.params, forms=result.forms, error=result.error,
            )
            # Ademas de guardarse como CrawledPage (para el arbol de
            # superficie), cada pagina con una respuesta real se suma al
            # HTTP History como cualquier otra transaccion (Repeater/
            # Proxy): asi queda disponible de inmediato para TODOS los
            # escaneres existentes (pasivo, activo, API, JS, reglas
            # personalizadas) sin que ninguno tenga que aprender a leer
            # CrawledPage por separado. No se duplica contenido ya visto
            # (is_duplicate), ni errores de red sin respuesta.
            if result.status_code is not None and not result.is_duplicate:
                self.project.record_transaction(
                    method=result.method, url=result.url, request_headers={}, request_body="",
                    status_code=result.status_code, response_headers=result.response_headers,
                    response_body=result.response_body, response_size=result.response_size,
                    duration_ms=result.duration_ms, error=result.error, source="crawler",
                )
                self.on_transaction_saved()
        self._add_tree_node(result, persist=True)

    def _add_tree_node(self, result: CrawledPageResult, persist: bool) -> None:
        status = str(result.status_code) if result.status_code else (result.error or "ERR")
        label = result.url + ("  [duplicado]" if result.is_duplicate else "")
        item = QTreeWidgetItem([label, status, result.discovered_via])
        color = _status_color(result.status_code, result.error)
        if color:
            item.setForeground(1, QColor(color))

        parent_item = self._tree_items.get(result.parent_url) if result.parent_url else None
        if parent_item is not None:
            parent_item.addChild(item)
        else:
            self.tree.addTopLevelItem(item)

        self._tree_items[result.url] = item
        self._page_data[id(item)] = result
        if persist:
            self.tree.expandItem(item.parent() or item)

        self._pages_count += 1
        if result.is_duplicate:
            self._duplicates_count += 1
        self._forms_count += len(result.forms)
        self._update_summary_label()

    def _update_summary_label(self) -> None:
        self.summary_label.setText(
            f"Paginas: {self._pages_count}   Duplicados: {self._duplicates_count}   "
            f"Formularios: {self._forms_count}"
        )

    def _show_selected_detail(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        result = self._page_data.get(id(items[0]))
        if result is None:
            return
        lines = [
            f"URL: {result.url}",
            f"Metodo: {result.method}  Estado: {result.status_code}  Profundidad: {result.depth}",
            f"Content-Type: {result.content_type}",
            f"Titulo: {result.title}",
            f"Descubierto via: {result.discovered_via}  Padre: {result.parent_url or '(raiz)'}",
            f"Duplicado de contenido ya visto: {result.is_duplicate}",
        ]
        if result.error:
            lines.append(f"Error: {result.error}")
        if result.params:
            lines.append("")
            lines.append(f"Parametros detectados ({len(result.params)}):")
            for p in result.params:
                lines.append(f"  - {p.get('name')} (fuente: {p.get('source')})")
        if result.forms:
            lines.append("")
            lines.append(f"Formularios detectados ({len(result.forms)}):")
            for f in result.forms:
                lines.append(f"  - {f.get('method')} {f.get('action')} campos={f.get('fields')}")
        self.detail_view.setPlainText("\n".join(lines))
