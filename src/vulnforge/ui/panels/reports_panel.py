"""Panel Informes: genera un informe (PDF/HTML/JSON/CSV/SARIF) del
proyecto activo, y compara dos escaneos (el actual contra un informe
JSON exportado anteriormente).
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.licensing.store import is_pro_unlocked
from vulnforge.core.project_manager import OpenProject
from vulnforge.core.reports import exporters
from vulnforge.core.reports.generator import build_report
from vulnforge.core.reports.branding import load_branding
from vulnforge.core.reports.pdf import write_pdf
from vulnforge.ui.dialogs.branding_dialog import BrandingDialog
from vulnforge.core.reports.scan_diff import compare_scans
from vulnforge.ui.theme import SEVERITY_COLORS
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.severity_badges import SeverityBadgeRow
from vulnforge.ui.widgets.status_colors import status_pill_style

_FORMATS = {
    "HTML": ("html", "Paginas HTML (*.html)"),
    "PDF": ("pdf", "Documentos PDF (*.pdf)"),
    "JSON": ("json", "JSON (*.json)"),
    "CSV": ("csv", "CSV (*.csv)"),
    "SARIF (CI/CD, GitHub Code Scanning)": ("sarif", "SARIF (*.sarif *.json)"),
}

_OK_GREEN = "#4caf50"
# (etiqueta, color) por tipo de cambio en el comparador: lo nuevo es lo
# urgente (rojo), lo corregido es la buena noticia (verde).
_DIFF_KINDS = {
    "nuevo": ("NUEVO", SEVERITY_COLORS["critical"]),
    "corregido": ("CORREGIDO", _OK_GREEN),
    "severidad": ("CAMBIO DE SEVERIDAD", SEVERITY_COLORS["medium"]),
    "persistente": ("PERSISTENTE", SEVERITY_COLORS["informational"]),
}


def _pill(text: str, color: str) -> QLabel:
    label = QLabel(text)
    label.setStyleSheet(status_pill_style(color))
    return label


class ReportsPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        # Varias tarjetas apiladas (resumen, generar, comparador, evidencia
        # verificable); sin scroll se comprimen todas para entrar en la
        # ventana, igual que le paso al Proxy antes.
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        scroll_area.setWidget(scroll_content)
        outer_layout.addWidget(scroll_area)

        title = QLabel("Informes")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel("Abre un proyecto para generar un informe.")
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        # --- Resumen de lo que va a entrar en el informe ---
        summary_card, summary_layout = _card("Contenido actual del proyecto (lo que va a entrar en el informe)")
        self.total_label = QLabel("Hallazgos totales: 0")
        self.total_label.setObjectName("CardCaption")
        summary_layout.addWidget(self.total_label)
        self.severity_badges = SeverityBadgeRow()
        summary_layout.addWidget(self.severity_badges)
        layout.addWidget(summary_card)

        # --- Generar informe ---
        gen_card, gen_layout = _card("Generar informe")
        gen_row = QHBoxLayout()
        self.format_combo = QComboBox()
        self.format_combo.addItems(list(_FORMATS.keys()))
        self.generate_btn = QPushButton("Generar informe...")
        self.generate_btn.clicked.connect(self._generate_report)
        self.branding_btn = QPushButton("Configurar marca (white-label)...")
        self.branding_btn.setToolTip(
            "Reemplaza el logo/nombre/color de VulnForgeTH por los tuyos en el PDF - util si "
            "entregas el informe a tu propio cliente bajo tu marca. Se guarda en ~/.vulnforge, "
            "no por proyecto: aplica a todos los informes que generes despues de configurarla."
        )
        self.branding_btn.clicked.connect(self._open_branding_dialog)
        self._pro_branding_tooltip = self.branding_btn.toolTip()
        gen_row.addWidget(QLabel("Formato:"))
        gen_row.addWidget(self.format_combo)
        gen_row.addWidget(self.generate_btn)
        gen_row.addWidget(self.branding_btn)
        gen_row.addStretch(1)
        gen_layout.addLayout(gen_row)

        self.gen_status_label = QLabel("")
        self.gen_status_label.setObjectName("CardCaption")
        self.gen_status_label.setWordWrap(True)
        gen_layout.addWidget(self.gen_status_label)
        layout.addWidget(gen_card)

        # --- Comparador de escaneos ---
        compare_card, compare_layout = _card("Comparador de escaneos (actual vs. un informe JSON anterior)")
        compare_row = QHBoxLayout()
        self.compare_btn = QPushButton("Comparar con un informe JSON anterior...")
        self.compare_btn.clicked.connect(self._run_comparison)
        compare_row.addWidget(self.compare_btn)
        compare_row.addStretch(1)
        compare_layout.addLayout(compare_row)

        self.compare_source_label = QLabel("")
        self.compare_source_label.setObjectName("CardCaption")
        self.compare_source_label.setWordWrap(True)
        compare_layout.addWidget(self.compare_source_label)

        pills_row = QHBoxLayout()
        self.pill_new = _pill("Nuevos: 0", SEVERITY_COLORS["critical"])
        self.pill_fixed = _pill("Corregidos: 0", _OK_GREEN)
        self.pill_changed = _pill("Cambios de severidad: 0", SEVERITY_COLORS["medium"])
        self.pill_persistent = _pill("Persistentes: 0", SEVERITY_COLORS["informational"])
        for pill in (self.pill_new, self.pill_fixed, self.pill_changed, self.pill_persistent):
            pills_row.addWidget(pill)
        pills_row.addStretch(1)
        compare_layout.addLayout(pills_row)

        self.diff_table = QTableWidget(0, 4)
        self.diff_table.setHorizontalHeaderLabels(["Cambio", "Severidad", "Titulo", "Metodo / URL"])
        self.diff_table.setAlternatingRowColors(True)
        self.diff_table.setSortingEnabled(True)
        self.diff_table.verticalHeader().setVisible(False)
        self.diff_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.diff_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.diff_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        compare_layout.addWidget(self.diff_table, stretch=1)
        layout.addWidget(compare_card, stretch=1)

        # --- Evidencia verificable (Evidence Integrity Engine) ---
        evidence_card, evidence_layout = _card(
            "Evidencia verificable (paquete .zip firmado con hash SHA-256 por archivo)"
        )
        evidence_intro = QLabel(
            "Empaqueta la solicitud/respuesta original y las capturas de cada hallazgo junto a un "
            "manifest.json firmado con una clave propia de esta instalacion. Quien reciba el .zip "
            "puede verificar que nada fue alterado despues de exportarlo, sin depender de nada mas "
            "que el propio archivo."
        )
        evidence_intro.setWordWrap(True)
        evidence_intro.setObjectName("CardCaption")
        evidence_layout.addWidget(evidence_intro)

        evidence_row = QHBoxLayout()
        self.export_evidence_btn = QPushButton("Exportar paquete verificable...")
        self.export_evidence_btn.clicked.connect(self._export_evidence_package)
        self.verify_evidence_btn = QPushButton("Verificar paquete...")
        self.verify_evidence_btn.setObjectName("SecondaryButton")
        self.verify_evidence_btn.clicked.connect(self._verify_evidence_package)
        self.show_fingerprint_btn = QPushButton("Mi huella de firma...")
        self.show_fingerprint_btn.setObjectName("SecondaryButton")
        self.show_fingerprint_btn.setToolTip(
            "Huella de la clave con la que esta instalacion firma los paquetes. Compartila de "
            "antemano, por un canal de confianza (no dentro del mismo .zip), con quien vaya a "
            "verificar tus paquetes mas adelante."
        )
        self.show_fingerprint_btn.clicked.connect(self._show_signing_fingerprint)
        evidence_row.addWidget(self.export_evidence_btn)
        evidence_row.addWidget(self.verify_evidence_btn)
        evidence_row.addWidget(self.show_fingerprint_btn)
        evidence_row.addStretch(1)
        evidence_layout.addLayout(evidence_row)

        self.evidence_status_label = QLabel("")
        self.evidence_status_label.setWordWrap(True)
        evidence_layout.addWidget(self.evidence_status_label)
        layout.addWidget(evidence_card)

        self._update_enabled_state()
        self.refresh_license_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self._update_enabled_state()
        self._refresh_summary()

    def showEvent(self, event) -> None:  # noqa: N802 - metodo de Qt
        # Los hallazgos se guardan desde otros paneles: refrescar al
        # entrar a Informes para que el resumen nunca este desactualizado.
        super().showEvent(event)
        self._refresh_summary()
        self.refresh_license_state()

    def refresh_license_state(self) -> None:
        unlocked = is_pro_unlocked()
        self.branding_btn.setEnabled(unlocked)
        if unlocked:
            self.branding_btn.setToolTip(self._pro_branding_tooltip)
        else:
            self.branding_btn.setToolTip(
                "Funcion Pro: activa una licencia (boton 'Pro' arriba a la izquierda) para "
                "desbloquear el white-label de informes."
            )

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.generate_btn.setEnabled(enabled)
        self.compare_btn.setEnabled(enabled)
        self.export_evidence_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    def _refresh_summary(self) -> None:
        if self.project is None:
            self.total_label.setText("Hallazgos totales: 0")
            self.severity_badges.set_counts({})
            return
        findings = self.project.list_findings()
        counts: dict[str, int] = {}
        for f in findings:
            severity = f.severity.value if hasattr(f.severity, "value") else f.severity
            counts[severity] = counts.get(severity, 0) + 1
        self.total_label.setText(f"Hallazgos totales: {len(findings)}")
        self.severity_badges.set_counts(counts)

    def _open_branding_dialog(self) -> None:
        if not is_pro_unlocked():
            QMessageBox.information(
                self, "Funcion Pro",
                "El white-label de informes requiere una licencia Pro activa. "
                "Activala con el boton 'Pro' arriba a la izquierda.",
            )
            return
        dialog = BrandingDialog(self)
        dialog.exec()

    # --- Evidencia verificable --------------------------------------------
    def _export_evidence_package(self) -> None:
        if self.project is None:
            return
        default_name = f"evidencia_{self.project.model.name}.zip"
        path_str, _ = QFileDialog.getSaveFileName(
            self, "Exportar paquete de evidencia verificable", default_name, "Paquete ZIP (*.zip)"
        )
        if not path_str:
            return
        try:
            self.project.export_verifiable_evidence_package(Path(path_str))
        except OSError as exc:
            QMessageBox.critical(self, "No se pudo exportar", str(exc))
            return
        self.evidence_status_label.setText(f"Paquete exportado: {path_str}")
        QMessageBox.information(
            self, "Paquete exportado",
            "El paquete quedo firmado con la clave de esta instalacion. Cualquiera que lo reciba "
            "puede verificarlo con el boton 'Verificar paquete...' (la clave publica viaja dentro "
            "del propio .zip).",
        )

    def _verify_evidence_package(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Verificar paquete de evidencia", "", "Paquete ZIP (*.zip)")
        if not path_str:
            return
        from vulnforge.core.evidence.verify_package import verify_package

        expected_fingerprint, confirmed = QInputDialog.getText(
            self, "Huella esperada (opcional)",
            "Si ya conoces la huella de quien te mando este paquete, pegala aca para confirmar que "
            "viene de esa instalacion y no de una clave cualquiera auto-generada. Deja vacio para "
            "verificar solo consistencia interna (firma + hashes).",
        )
        if not confirmed:
            return

        result = verify_package(Path(path_str), expected_signer_fingerprint=expected_fingerprint.strip() or None)
        self.evidence_status_label.setText(result.reason)
        if result.valid:
            QMessageBox.information(self, "Paquete autentico", result.reason)
        else:
            detail = result.reason
            if result.tampered_files:
                detail += "\n\nArchivos alterados: " + ", ".join(result.tampered_files)
            if result.missing_files:
                detail += "\n\nArchivos faltantes: " + ", ".join(result.missing_files)
            if result.fingerprint_matches is False:
                detail += (
                    f"\n\nHuella esperada: {expected_fingerprint.strip()}"
                    f"\nHuella del firmante: {result.signer_fingerprint}"
                )
            QMessageBox.warning(self, "El paquete NO es autentico", detail)

    def _show_signing_fingerprint(self) -> None:
        from vulnforge.core.evidence.signing import current_installation_fingerprint

        fingerprint = current_installation_fingerprint()
        QMessageBox.information(
            self, "Huella de firma de esta instalacion",
            f"{fingerprint}\n\n"
            "Comparti esta huella con quien vaya a recibir tus paquetes de evidencia, por un canal "
            "de confianza (no dentro del mismo .zip), para que puedan confirmar mas adelante que un "
            "paquete realmente viene de esta instalacion.",
        )

    # --- Generar informe --------------------------------------------------
    def _generate_report(self) -> None:
        if self.project is None:
            return
        fmt_label = self.format_combo.currentText()
        extension, file_filter = _FORMATS[fmt_label]

        default_name = f"informe_{self.project.model.name}.{extension}"
        path_str, _ = QFileDialog.getSaveFileName(self, "Guardar informe", default_name, file_filter)
        if not path_str:
            return
        path = Path(path_str)

        report = build_report(self.project)
        try:
            if extension == "html":
                path.write_text(exporters.to_html(report), encoding="utf-8")
            elif extension == "json":
                path.write_text(exporters.to_json(report), encoding="utf-8")
            elif extension == "csv":
                path.write_text(exporters.to_csv(report), encoding="utf-8")
            elif extension == "sarif":
                path.write_text(exporters.to_sarif(report), encoding="utf-8")
            elif extension == "pdf":
                write_pdf(report, path, branding=load_branding())
        except OSError as exc:
            QMessageBox.critical(self, "No se pudo guardar", str(exc))
            return

        self.gen_status_label.setText(
            f"Informe guardado en {path} ({len(report.findings)} hallazgo(s))."
        )

    # --- Comparador de escaneos -------------------------------------------
    def _run_comparison(self) -> None:
        if self.project is None:
            return
        path_str, _ = QFileDialog.getOpenFileName(
            self, "Seleccionar informe JSON anterior", "", "JSON (*.json)"
        )
        if not path_str:
            return

        try:
            old_text = Path(path_str).read_text(encoding="utf-8")
            old_report = exporters.from_json(old_text)
        except (OSError, ValueError, KeyError) as exc:
            QMessageBox.warning(self, "Informe invalido", f"No se pudo leer el informe anterior: {exc}")
            return

        new_report = build_report(self.project)
        diff = compare_scans(old_report.findings, new_report.findings)

        self.compare_source_label.setText(
            f"Comparando contra: {path_str}  |  anterior: {old_report.generated_at}  |  "
            f"actual: {new_report.generated_at}"
        )
        self.pill_new.setText(f"Nuevos: {len(diff.new_findings)}")
        self.pill_fixed.setText(f"Corregidos: {len(diff.fixed_findings)}")
        self.pill_changed.setText(f"Cambios de severidad: {len(diff.severity_changes)}")
        self.pill_persistent.setText(f"Persistentes: {len(diff.persistent_findings)}")

        rows = (
            [("nuevo", f.severity, f) for f in diff.new_findings]
            + [("corregido", f.severity, f) for f in diff.fixed_findings]
            + [("severidad", f"{old.severity} -> {new.severity}", new) for old, new in diff.severity_changes]
            + [("persistente", f.severity, f) for f in diff.persistent_findings]
        )
        self.diff_table.setSortingEnabled(False)
        self.diff_table.setRowCount(len(rows))
        for i, (kind, severity_text, finding) in enumerate(rows):
            label, color = _DIFF_KINDS[kind]
            kind_item = QTableWidgetItem(label)
            kind_item.setForeground(QColor(color))
            font = kind_item.font()
            font.setBold(True)
            kind_item.setFont(font)
            self.diff_table.setItem(i, 0, kind_item)

            severity_item = QTableWidgetItem(severity_text.upper())
            # Para un cambio de severidad se colorea con la severidad NUEVA.
            sev_key = severity_text.split(" -> ")[-1]
            sev_color = SEVERITY_COLORS.get(sev_key)
            if sev_color:
                severity_item.setForeground(QColor(sev_color))
            self.diff_table.setItem(i, 1, severity_item)
            self.diff_table.setItem(i, 2, QTableWidgetItem(finding.title))
            self.diff_table.setItem(i, 3, QTableWidgetItem(f"{finding.method} {finding.url}"))
        self.diff_table.setSortingEnabled(True)
