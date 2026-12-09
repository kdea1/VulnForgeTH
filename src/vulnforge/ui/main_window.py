"""Ventana principal: barra lateral con marca y secciones agrupadas +
panel apilado (QStackedWidget).

La navegacion es deliberadamente distinta a la de Burp Suite (dos filas
de pestanas horizontales arriba, acento naranja): aqui es una barra
lateral vertical con la marca propia, secciones agrupadas por etapa del
trabajo (Principal / Trafico / Ataque / Analisis / Salida), un icono
propio por panel y la paleta de marca cian -> violeta.
"""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from vulnforge import __version__
from vulnforge.core.project_manager import OpenProject, ProjectManager
from vulnforge.ui.command_palette import Command, CommandPalette
from vulnforge.ui.dialogs.about_dialog import AboutDialog
from vulnforge.ui.dialogs.license_dialog import LicenseDialog
from vulnforge.ui.dialogs.first_project_wizard import FirstProjectWizard
from vulnforge.ui.icons import logo_pixmap, nav_icon
from vulnforge.ui.theme import BRAND_VIOLET
from vulnforge.ui.win_titlebar import apply_brand_titlebar
from vulnforge.ui.panels.api_security_panel import ApiSecurityPanel
from vulnforge.ui.panels.auth_panel import AuthPanel
from vulnforge.ui.panels.crawler_panel import CrawlerPanel
from vulnforge.ui.panels.dashboard_panel import DashboardPanel
from vulnforge.ui.panels.extensions_panel import ExtensionsPanel
from vulnforge.ui.panels.history_panel import HistoryPanel
from vulnforge.ui.panels.intruder_panel import IntruderPanel
from vulnforge.ui.panels.projects_panel import ProjectsPanel
from vulnforge.ui.panels.proxy_panel import ProxyPanel
from vulnforge.ui.panels.recon_panel import ReconPanel
from vulnforge.ui.panels.repeater_panel import RepeaterPanel
from vulnforge.ui.panels.reports_panel import ReportsPanel
from vulnforge.ui.panels.vulnerabilities_panel import VulnerabilitiesPanel

# (titulo de seccion, [(texto, atributo del panel, icono), ...]) - el
# orden aqui es el orden visual; el panel al que lleva cada fila se
# resuelve por atributo, no por posicion, asi reordenar no rompe nada.
NAV_GROUPS = [
    ("PRINCIPAL", [
        ("Dashboard", "dashboard_panel", "dashboard"),
        ("Proyectos", "projects_panel", "projects"),
    ]),
    ("TRAFICO", [
        ("Proxy", "proxy_panel", "proxy"),
        ("HTTP History", "history_panel", "history"),
        ("Repeater", "repeater_panel", "repeater"),
    ]),
    ("ATAQUE", [
        ("Intruder", "intruder_panel", "intruder"),
        ("Crawler", "crawler_panel", "crawler"),
    ]),
    ("ANALISIS", [
        ("Vulnerabilidades", "vulnerabilities_panel", "vulns"),
        ("API Security", "api_security_panel", "api"),
        ("Autenticacion", "auth_panel", "auth"),
        ("Recon (TLS/JS/DNS)", "recon_panel", "recon"),
    ]),
    ("SALIDA", [
        ("Informes", "reports_panel", "reports"),
        ("Extensiones", "extensions_panel", "extensions"),
    ]),
]
NAV_ITEMS = [label for _section, entries in NAV_GROUPS for label, _attr, _icon in entries]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"VulnForgeTH v{__version__}")
        self.resize(1320, 840)

        self.project_manager = ProjectManager()
        self.current_project: OpenProject | None = None

        central = QWidget()
        self.setCentralWidget(central)
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(232)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        sidebar_layout.addWidget(self._build_brand_header())

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("SideNav")
        self.nav_list.setIconSize(QSize(18, 18))
        sidebar_layout.addWidget(self.nav_list, stretch=1)

        shortcut_hint = QLabel("Ctrl+K  ·  paleta de comandos")
        shortcut_hint.setObjectName("ShortcutHint")
        shortcut_hint.setToolTip(
            "Ctrl+K: buscar cualquier panel o accion\n"
            "Ctrl+1 ... Ctrl+9: ir a los primeros 9 paneles de la barra\n"
            "Ctrl+F: ir al buscador del panel actual (History, Vulnerabilidades)"
        )
        sidebar_layout.addWidget(shortcut_hint)

        self.project_badge = QLabel("Sin proyecto abierto")
        self.project_badge.setObjectName("ProjectBadge")
        self.project_badge.setWordWrap(True)
        sidebar_layout.addWidget(self.project_badge)
        layout.addWidget(sidebar)

        self.stack = QStackedWidget()
        self.stack.setObjectName("MainStack")
        layout.addWidget(self.stack, stretch=1)

        self.dashboard_panel = DashboardPanel(
            on_create_project=self.open_project_wizard,
            on_open_project=lambda: self._select_panel(self.projects_panel),
        )
        self.projects_panel = ProjectsPanel(
            self.project_manager, self._on_project_opened, on_open_wizard=self.open_project_wizard
        )
        self.proxy_panel = ProxyPanel(self._on_transaction_saved)
        self.history_panel = HistoryPanel()
        self.repeater_panel = RepeaterPanel(self._on_transaction_saved)
        self.intruder_panel = IntruderPanel()
        self.crawler_panel = CrawlerPanel(self._on_transaction_saved)
        self.api_security_panel = ApiSecurityPanel()
        self.auth_panel = AuthPanel()
        self.vulnerabilities_panel = VulnerabilitiesPanel()
        self.reports_panel = ReportsPanel()
        self.extensions_panel = ExtensionsPanel()
        self.recon_panel = ReconPanel()

        self._populate_nav()
        self.nav_list.currentItemChanged.connect(self._on_nav_item_changed)
        self._select_panel(self.dashboard_panel)

        status_bar = QStatusBar()
        self.setStatusBar(status_bar)
        status_bar.showMessage(
            "Sin proyecto abierto. Usa solo objetivos autorizados por escrito."
        )

        apply_brand_titlebar(self, caption="#0b0d1c", text="#e4e6ec", border=BRAND_VIOLET)

        self.command_palette = CommandPalette(self._build_commands, self)
        QShortcut(QKeySequence("Ctrl+K"), self, activated=self.command_palette.open_palette)
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._focus_panel_search)
        for number, panel in enumerate(self._nav_panels()[:9], start=1):
            QShortcut(QKeySequence(f"Ctrl+{number}"), self,
                      activated=lambda p=panel: self._select_panel(p))

    # --- Asistente de primer proyecto -----------------------------------
    def open_project_wizard(self) -> None:
        wizard = FirstProjectWizard(self.project_manager, self)
        if wizard.exec() and wizard.created_project is not None:
            self.projects_panel.refresh_projects_list()
            self.projects_panel._activate_project(wizard.created_project)
            self._select_panel(self.dashboard_panel)
            self.statusBar().showMessage(
                f"Proyecto '{wizard.created_project.model.name}' creado. "
                "Siguiente paso: inicia el Proxy o manda una solicitud desde Repeater.", 10000,
            )

    def maybe_show_first_run_wizard(self) -> None:
        """Primer uso (todavia no existe ningun proyecto): abre el asistente
        solo. Se llama desde main(), no desde __init__, para que construir
        la ventana (en pruebas, por ejemplo) nunca abra un dialogo modal."""
        if not self.project_manager.list_projects():
            self.open_project_wizard()

    # --- Paleta de comandos y atajos -----------------------------------
    def _nav_panels(self) -> list[QWidget]:
        """Los paneles en el orden visual de la barra lateral."""
        return [getattr(self, attr) for _s, entries in NAV_GROUPS for _l, attr, _i in entries]

    def _focus_panel_search(self) -> None:
        search = getattr(self.stack.currentWidget(), "search_input", None)
        if search is not None:
            search.setFocus()
            search.selectAll()

    def _go_and_click(self, panel: QWidget, button) -> None:
        self._select_panel(panel)
        if button.isEnabled():
            button.click()
        else:
            self.statusBar().showMessage(
                "Esa accion no esta disponible todavia: abre un proyecto (o completa los datos del panel).",
                6000,
            )

    def _go_and_search(self, panel: QWidget) -> None:
        self._select_panel(panel)
        self._focus_panel_search()

    def _build_commands(self) -> list[Command]:
        commands: list[Command] = []
        for number, (label, panel) in enumerate(
            ((label, getattr(self, attr)) for _s, entries in NAV_GROUPS for label, attr, _i in entries), start=1
        ):
            hint = f"Ir al panel  ·  Ctrl+{number}" if number <= 9 else "Ir al panel"
            commands.append(Command(f"Ir a {label}", hint, lambda p=panel: self._select_panel(p)))

        vulns, reports, proxy = self.vulnerabilities_panel, self.reports_panel, self.proxy_panel
        commands += [
            Command("Crear proyecto con el asistente", "Proyectos", self.open_project_wizard),
            Command("Abrir un proyecto existente", "Proyectos", lambda: self._select_panel(self.projects_panel)),
            Command("Iniciar / detener el proxy", "Proxy", lambda: self._go_and_click(proxy, proxy.start_btn)),
            Command("Exportar certificado CA del proxy", "Proxy",
                    lambda: (self._select_panel(proxy), proxy._export_ca())),
            Command("Nueva pestana de Repeater", "Repeater",
                    lambda: (self._select_panel(self.repeater_panel), self.repeater_panel._add_tab())),
            Command("Iniciar / detener el rastreo", "Crawler",
                    lambda: self._go_and_click(self.crawler_panel, self.crawler_panel.start_btn)),
            Command("Buscar en HTTP History", "Buscar  ·  Ctrl+F", lambda: self._go_and_search(self.history_panel)),
            Command("Buscar hallazgos", "Buscar  ·  Ctrl+F", lambda: self._go_and_search(vulns)),
            Command("Escanear historial (pasivo)", "Vulnerabilidades",
                    lambda: self._go_and_click(vulns, vulns.passive_scan_btn)),
            Command("Escanear activamente (SQLi/XSS/SSRF...)", "Vulnerabilidades",
                    lambda: self._go_and_click(vulns, vulns.active_scan_btn)),
            Command("Buscar cadenas de ataque", "Vulnerabilidades",
                    lambda: self._go_and_click(vulns, vulns.chains_btn)),
            Command("Correlacionar banners con CVEs (NVD)", "Recon",
                    lambda: self._go_and_click(self.recon_panel, self.recon_panel.cve_btn)),
            Command("Generar informe (PDF/HTML/JSON/CSV/SARIF)", "Informes",
                    lambda: self._go_and_click(reports, reports.generate_btn)),
            Command("Comparar con un informe anterior", "Informes",
                    lambda: self._go_and_click(reports, reports.compare_btn)),
        ]
        return commands

    # --- Barra lateral --------------------------------------------------
    def _build_brand_header(self) -> QWidget:
        header = QFrame()
        header.setObjectName("BrandHeader")
        row = QHBoxLayout(header)
        row.setContentsMargins(16, 18, 12, 14)
        row.setSpacing(10)

        logo = QLabel()
        logo.setPixmap(logo_pixmap(40))
        logo.setFixedSize(40, 40)
        row.addWidget(logo)

        texts = QVBoxLayout()
        texts.setSpacing(0)
        wordmark = QLabel("VulnForgeTH")
        wordmark.setObjectName("BrandWordmark")
        tagline = QLabel(f"v{__version__}")
        tagline.setObjectName("BrandTagline")
        texts.addWidget(wordmark)
        texts.addWidget(tagline)
        row.addLayout(texts, stretch=1)

        license_btn = QPushButton("Pro")
        license_btn.setObjectName("AboutButton")
        license_btn.setFixedSize(34, 26)
        license_btn.setToolTip("Activar/ver licencia Pro (desbloquea white-label y monitoreo continuo)")
        license_btn.clicked.connect(self._show_license_dialog)
        row.addWidget(license_btn)

        about_btn = QPushButton("?")
        about_btn.setObjectName("AboutButton")
        about_btn.setFixedSize(26, 26)
        about_btn.setToolTip("Acerca de VulnForgeTH")
        about_btn.clicked.connect(self._show_about_dialog)
        row.addWidget(about_btn)
        return header

    def _show_about_dialog(self) -> None:
        AboutDialog(self).exec()

    def _show_license_dialog(self) -> None:
        LicenseDialog(self).exec()
        # La licencia puede haber cambiado (activada/quitada): refrescar
        # el estado de los botones Pro en los paneles que dependen de ella.
        self.reports_panel.refresh_license_state()
        self.projects_panel.refresh_license_state()
        self.vulnerabilities_panel.refresh_license_state()

    def _populate_nav(self) -> None:
        """Cada fila de panel guarda en UserRole el widget al que lleva;
        las cabeceras de seccion no son seleccionables. Asi el orden
        visual de la barra no tiene que coincidir con el del QStackedWidget."""
        section_font = QFont()
        section_font.setPointSize(8)
        section_font.setBold(True)
        section_font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 1.4)

        for section, entries in NAV_GROUPS:
            header = QListWidgetItem(section, self.nav_list)
            header.setFlags(Qt.ItemFlag.NoItemFlags)
            header.setFont(section_font)
            header.setData(Qt.ItemDataRole.UserRole, None)
            header.setSizeHint(QSize(0, 30))
            for label, attr, icon_name in entries:
                panel = getattr(self, attr)
                self.stack.addWidget(panel)
                item = QListWidgetItem(nav_icon(icon_name), label, self.nav_list)
                item.setData(Qt.ItemDataRole.UserRole, panel)
                item.setSizeHint(QSize(0, 36))

    def _select_panel(self, panel: QWidget) -> None:
        for row in range(self.nav_list.count()):
            item = self.nav_list.item(row)
            if item.data(Qt.ItemDataRole.UserRole) is panel:
                self.nav_list.setCurrentItem(item)
                return

    def _on_nav_item_changed(self, current: QListWidgetItem | None, _previous) -> None:
        panel = current.data(Qt.ItemDataRole.UserRole) if current is not None else None
        if panel is None:
            return
        self.stack.setCurrentWidget(panel)
        if panel is self.dashboard_panel:
            # Hallazgos/CVEs/cadenas se guardan desde otros paneles (no
            # pasan por _on_transaction_saved); refrescar al VOLVER al
            # Dashboard es mas simple y robusto que cablear un callback
            # desde cada boton de escaneo de cada panel.
            self.dashboard_panel.refresh()

    def closeEvent(self, event) -> None:  # noqa: N802 - metodo de Qt
        if self.proxy_panel.proxy_server is not None and self.proxy_panel.proxy_server.is_running:
            self.proxy_panel.proxy_server.stop()
        if self.crawler_panel.engine is not None and self.crawler_panel.engine.is_running:
            self.crawler_panel.engine.stop()
        if self.intruder_panel.engine is not None and self.intruder_panel.engine.is_running:
            self.intruder_panel.engine.stop()
        super().closeEvent(event)

    def _on_project_opened(self, project: OpenProject) -> None:
        self.current_project = project
        self.dashboard_panel.set_project(project)
        self.proxy_panel.set_project(project)
        self.history_panel.set_project(project)
        self.repeater_panel.set_project(project)
        self.intruder_panel.set_project(project)
        self.crawler_panel.set_project(project)
        self.api_security_panel.set_project(project)
        self.auth_panel.set_project(project)
        self.vulnerabilities_panel.set_project(project)
        self.reports_panel.set_project(project)
        self.extensions_panel.set_project(project)
        self.recon_panel.set_project(project)
        self.statusBar().showMessage(f"Proyecto activo: {project.model.name}")
        lab = "  ·  laboratorio local" if project.model.allow_private_targets else ""
        self.project_badge.setText(f"PROYECTO ACTIVO\n{project.model.name}{lab}")
        self.project_badge.setProperty("active", True)
        self.project_badge.style().unpolish(self.project_badge)
        self.project_badge.style().polish(self.project_badge)

    def _on_transaction_saved(self) -> None:
        self.dashboard_panel.refresh()
        self.history_panel.refresh()
