"""Script de diagnostico (no es parte de la app): instancia cada panel
y dialogo real, los agranda a un tamano "pantalla completa" tipico, y
reporta cualquier QPushButton cuyo ancho real termine muy por encima
de su sizeHint - el mismo patron de bug que causaba que Forward/Drop
se vieran como barras enormes en el Proxy (QHBoxLayout de solo
botones sin un addStretch() final).

Corre offscreen (no necesita ver la pantalla):
    QT_QPA_PLATFORM=offscreen python tools/audit_button_stretch.py
"""
from __future__ import annotations

import sys

sys.path.insert(0, "src")

from PySide6.QtWidgets import QApplication, QPushButton  # noqa: E402

app = QApplication([])

WIDE = 2560
TALL = 1440
THRESHOLD_EXTRA_PX = 60  # margen antes de considerarlo "estirado", no solo mas ancho por el texto


def audit(label: str, widget) -> list[str]:
    problems = []
    widget.resize(WIDE, TALL)
    widget.show()
    app.processEvents()
    app.processEvents()
    for btn in widget.findChildren(QPushButton):
        hint_w = btn.sizeHint().width()
        actual_w = btn.width()
        if actual_w - hint_w > THRESHOLD_EXTRA_PX:
            problems.append(f"  [{label}] {btn.text()!r}: ancho real={actual_w} vs sizeHint={hint_w}")
    widget.hide()
    return problems


all_problems: list[str] = []

# --- Paneles -----------------------------------------------------------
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

# --- Dialogos (los que no requieren argumentos complejos) ---------------
from vulnforge.ui.dialogs.about_dialog import AboutDialog
from vulnforge.ui.dialogs.branding_dialog import BrandingDialog
from vulnforge.ui.dialogs.collaborator_dialog import CollaboratorDialog
from vulnforge.ui.dialogs.monitoring_dialog import MonitoringDialog
from vulnforge.ui.dialogs.session_fixation_dialog import SessionFixationDialog
from vulnforge.ui.dialogs.jwt_alg_confusion_dialog import JwtAlgConfusionDialog
from vulnforge.ui.dialogs.license_dialog import LicenseDialog

_demo_project_manager = ProjectManager(projects_dir=__import__("pathlib").Path(__import__("tempfile").mkdtemp()))
_demo_project = _demo_project_manager.create_project("AuditDemo", allow_private_targets=True)
_demo_tx = _demo_project.record_transaction(
    method="POST", url="http://127.0.0.1:1/login", request_headers={}, request_body="",
    status_code=200, response_headers={}, response_body="", response_size=0, duration_ms=1.0,
    error="", source="repeater",
)

dialogs = [
    ("AboutDialog", AboutDialog()),
    ("BrandingDialog", BrandingDialog()),
    ("CollaboratorDialog", CollaboratorDialog()),
    ("MonitoringDialog", MonitoringDialog(_demo_project)),
    ("SessionFixationDialog", SessionFixationDialog(_demo_project, _demo_tx)),
    ("JwtAlgConfusionDialog", JwtAlgConfusionDialog(_demo_project, _demo_tx)),
    ("LicenseDialog", LicenseDialog()),
]
for label, dlg in dialogs:
    try:
        all_problems += audit(label, dlg)
    except Exception as exc:  # pragma: no cover
        all_problems.append(f"  [{label}] ERROR instanciando/midiendo: {exc}")

print(f"Paneles/dialogos auditados: {len(panels) + len(dialogs)}")
if all_problems:
    print(f"\n{len(all_problems)} boton(es) con ancho anormal (posible addStretch faltante):")
    for p in all_problems:
        print(p)
    sys.exit(1)
else:
    print("Ningun boton con ancho anormal detectado.")
    sys.exit(0)
