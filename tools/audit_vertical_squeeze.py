"""Script de diagnostico (no es parte de la app): instancia cada panel
a una altura de notebook realista (1600x768, mas chica que los
2560x1440 "pantalla completa" de audit_button_stretch.py) y reporta
cualquier widget cuyo alto real termine muy por debajo de su
sizeHint - el mismo patron de bug que afecto al Proxy y a
Vulnerabilidades (muchas secciones apiladas en un QVBoxLayout sin
QScrollArea, asi que Qt las comprime a todas en vez de dejar scroll).

Corre offscreen (no necesita ver la pantalla):
    QT_QPA_PLATFORM=offscreen python tools/audit_vertical_squeeze.py
"""
from __future__ import annotations

import sys

sys.path.insert(0, "src")

from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QListWidget,
    QPlainTextEdit,
    QScrollArea,
    QTableWidget,
    QTextEdit,
    QTreeWidget,
    QWidget,
)

app = QApplication([])

WIDTH = 1600
HEIGHT = 768
THRESHOLD_MISSING_PX = 40  # margen antes de considerarlo "comprimido"

# Estos widgets manejan su propio scroll interno: que Qt les de menos
# espacio que su sizeHint es el comportamiento normal (aparece una
# scrollbar PROPIA), no el bug que este script busca. El bug real es
# un contenedor (Card/QFrame, QWidget generico, QSplitter) que apila
# varios widgets y, sin un QScrollArea en su cadena de padres, los
# aplasta a todos encima unos de otros - eso si produce texto
# superpuesto ilegible, como paso en Proxy y Vulnerabilidades.
_SELF_SCROLLING_TYPES = (QTableWidget, QPlainTextEdit, QTextEdit, QListWidget, QTreeWidget)


def _has_scroll_area_ancestor(widget: QWidget, stop_at: QWidget) -> bool:
    parent = widget.parentWidget()
    while parent is not None and parent is not stop_at.parentWidget():
        if isinstance(parent, QScrollArea):
            return True
        parent = parent.parentWidget()
    return False


def audit(label: str, widget: QWidget) -> list[str]:
    problems = []
    widget.resize(WIDTH, HEIGHT)
    widget.show()
    app.processEvents()
    app.processEvents()
    for child in widget.findChildren(QWidget):
        if not child.isVisible():
            continue
        if isinstance(child, _SELF_SCROLLING_TYPES):
            continue
        if _has_scroll_area_ancestor(child, widget):
            continue
        hint_h = child.sizeHint().height()
        actual_h = child.height()
        # sizeHint() de 0 o negativo es "no opina", no un problema real
        # (comun en contenedores genericos QWidget sin layout propio).
        if hint_h <= 0:
            continue
        if hint_h - actual_h > THRESHOLD_MISSING_PX:
            name = child.objectName() or type(child).__name__
            text = getattr(child, "text", lambda: "")()
            label_bit = f" {text!r}" if text else ""
            problems.append(
                f"  [{label}] {type(child).__name__}({name}){label_bit}: "
                f"alto real={actual_h} vs sizeHint={hint_h}"
            )
    widget.hide()
    return problems


all_problems: list[str] = []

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
from vulnforge.core.project_manager import ProjectManager

_noop = lambda *a, **k: None

panels = [
    ("ApiSecurityPanel", ApiSecurityPanel()),
    ("AuthPanel", AuthPanel()),
    ("CrawlerPanel", CrawlerPanel(_noop)),
    ("DashboardPanel", DashboardPanel()),
    ("ExtensionsPanel", ExtensionsPanel()),
    ("HistoryPanel", HistoryPanel()),
    ("IntruderPanel", IntruderPanel()),
    ("ProjectsPanel", ProjectsPanel(ProjectManager(), _noop, _noop)),
    ("ProxyPanel", ProxyPanel(_noop)),
    ("ReconPanel", ReconPanel()),
    ("RepeaterPanel", RepeaterPanel(_noop)),
    ("ReportsPanel", ReportsPanel()),
    ("VulnerabilitiesPanel", VulnerabilitiesPanel()),
]

for label, panel in panels:
    try:
        all_problems += audit(label, panel)
    except Exception as exc:  # pragma: no cover - script de diagnostico
        all_problems.append(f"  [{label}] ERROR instanciando/midiendo: {exc}")

print(f"Paneles auditados: {len(panels)}")
if all_problems:
    print(f"\n{len(all_problems)} widget(s) comprimido(s) por debajo de su sizeHint:")
    for p in all_problems:
        print(p)
    sys.exit(1)
else:
    print("Ningun widget comprimido detectado a 1600x768.")
    sys.exit(0)
