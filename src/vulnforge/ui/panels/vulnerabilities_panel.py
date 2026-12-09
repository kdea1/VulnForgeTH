"""Panel Vulnerabilidades: ejecuta el escaner pasivo sobre el historial
HTTP del proyecto y lista los hallazgos.

El escaneo pasivo no envia ninguna solicitud nueva: solo relee lo que ya
esta guardado en HTTP History (Repeater/Proxy). Correr sobre el
historial puede tardar un poco si hay muchas transacciones, por lo que
se ejecuta en un hilo aparte para no congelar la UI.
"""
from __future__ import annotations

from PySide6.QtCore import QBuffer, QSize, QThread, QTimer, Qt, Signal
from PySide6.QtGui import QGuiApplication, QIcon, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

import dataclasses

from vulnforge.core import cvss as cvss_module
from vulnforge.core.classification import classify
from vulnforge.core.evidence.dedup import group_findings
from vulnforge.core.filters import FindingFilter, matches_finding
from vulnforge.core.integrations.credential_store import CredentialStore
from vulnforge.core.licensing.store import is_pro_unlocked
from vulnforge.core.scan_profiles import ScanProfileStore
from vulnforge.core.models import FindingStatus
from vulnforge.core.project_manager import OpenProject
from vulnforge.core.scanner.active.engine import ActiveScanConfig
from vulnforge.core.triage.noise_suppression import NoiseSuspectGroup
from vulnforge.ui.dialogs.integrations_dialog import IntegrationsDialog
from vulnforge.ui.theme import SEVERITY_COLORS as _SEVERITY_COLORS
from vulnforge.ui.widgets.attack_chain_graph import AttackChainGraphView
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.severity_badges import SeverityBadgeRow

_SEVERITY_FILTERS = [
    ("Todas las severidades", ""), ("Critica", "critical"), ("Alta", "high"),
    ("Media", "medium"), ("Baja", "low"), ("Informativa", "informational"),
]
_STATUS_FILTERS = [
    ("Todos los estados", ""), ("Vigentes (sin descartados)", "active"), ("Nuevos", "new"),
    ("Confirmados", "confirmed_by_analyst"), ("Resueltos", "resolved"),
    ("Regresiones (volvio tras marcarse resuelto)", "regressed"),
    ("Falsos positivos", "false_positive"), ("Ignorados", "ignored"),
]


class _CreateTicketWorker(QThread):
    finished_ok = Signal(bool, str, str)  # ok, url_or_empty, error_or_empty
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, finding_id: int, service: str, config: dict, parent=None):
        super().__init__(parent)
        self.project = project
        self.finding_id = finding_id
        self.service = service
        self.config = config

    def run(self) -> None:
        try:
            result = self.project.create_ticket_for_finding(self.finding_id, self.service, self.config)
            if result is None:
                self.finished_error.emit("El hallazgo ya no existe.")
            else:
                self.finished_ok.emit(result.ok, result.url, result.error)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class _RetestWorker(QThread):
    finished_ok = Signal(str, str)  # outcome, detail
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, finding_id: int, parent=None):
        super().__init__(parent)
        self.project = project
        self.finding_id = finding_id

    def run(self) -> None:
        try:
            result = self.project.retest_finding(self.finding_id)
            if result is None:
                self.finished_error.emit("El hallazgo ya no existe.")
            else:
                self.finished_ok.emit(result.outcome, result.detail)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class _PassiveScanWorker(QThread):
    finished_ok = Signal(int, list)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, parent=None):
        super().__init__(parent)
        self.project = project

    def run(self) -> None:
        try:
            total, errors = self.project.scan_history_passively()
            self.finished_ok.emit(total, errors)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class _ActiveScanWorker(QThread):
    finished_ok = Signal(int, list)
    finished_error = Signal(str)

    def __init__(
        self, project: OpenProject, config: ActiveScanConfig,
        session_check_url: str = "", session_check_headers: dict | None = None, parent=None,
    ):
        super().__init__(parent)
        self.project = project
        self.config = config
        self.session_check_url = session_check_url
        self.session_check_headers = session_check_headers or {}

    def run(self) -> None:
        try:
            total, errors = self.project.scan_history_actively(
                self.config,
                session_check_url=self.session_check_url or None,
                session_check_headers=self.session_check_headers,
            )
            self.finished_ok.emit(total, errors)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class VulnerabilitiesPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None
        self._passive_worker: _PassiveScanWorker | None = None
        self._active_worker: _ActiveScanWorker | None = None
        self._credential_store = CredentialStore()
        self._cvss_finding_id: int | None = None

        layout = QVBoxLayout(self)
        title = QLabel("Vulnerabilidades")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel(
            "Abre un proyecto con historial HTTP (Repeater/Proxy) para escanear."
        )
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        toolbar = QHBoxLayout()
        self.passive_scan_btn = QPushButton("Escanear historial (pasivo)")
        self.passive_scan_btn.clicked.connect(self._run_passive_scan)
        self.active_scan_btn = QPushButton("Escanear activamente (SQLi/XSS/SSRF/ID)")
        self.active_scan_btn.clicked.connect(self._run_active_scan)
        self.include_mutating_checkbox = QCheckBox("Incluir POST/PUT/DELETE")
        self.include_mutating_checkbox.setToolTip(
            "Usar con precaucion: envia pruebas a endpoints que pueden cambiar estado."
        )
        self.smuggling_checkbox = QCheckBox("Probar HTTP Request Smuggling")
        self.smuggling_checkbox.setToolTip(
            "Abre conexiones nuevas contra el objetivo real (no un laboratorio local)."
        )
        self.refresh_btn = QPushButton("Actualizar lista")
        self.refresh_btn.clicked.connect(self.refresh)
        self.group_checkbox = QCheckBox("Agrupar duplicados (por regla)")
        self.group_checkbox.toggled.connect(self.refresh)
        # Dos filas en vez de una: en una sola, botones + opciones forzaban
        # ~1640px de ancho minimo y la ventana no entraba en una notebook.
        toolbar.addWidget(self.passive_scan_btn)
        toolbar.addWidget(self.active_scan_btn)
        toolbar.addWidget(self.refresh_btn)
        toolbar.addStretch(1)
        layout.addLayout(toolbar)

        options_row = QHBoxLayout()
        options_row.addWidget(self.include_mutating_checkbox)
        options_row.addWidget(self.smuggling_checkbox)
        options_row.addWidget(self.group_checkbox)
        options_row.addStretch(1)
        layout.addLayout(options_row)

        session_check_row = QHBoxLayout()
        session_check_label = QLabel("Reverificar sesion durante el escaneo activo (opcional):")
        session_check_label.setToolTip(
            "Un escaneo activo real puede tardar minutos sobre cientos de transacciones. "
            "Si el perfil de sesion elegido expira a mitad de camino, el resto se probaria a "
            "ciegas contra una app deslogueada (puro ruido). Reverifica cada 20 transacciones "
            "contra esta URL y corta el escaneo apenas detecta 401/403."
        )
        self.session_check_profile_combo = QComboBox()
        self.session_check_profile_combo.addItem("Sin reverificacion", None)
        self.session_check_url_input = QLineEdit()
        self.session_check_url_input.setPlaceholderText("URL de prueba (ej. https://objetivo.test/api/perfil)")
        session_check_row.addWidget(session_check_label)
        session_check_row.addWidget(self.session_check_profile_combo)
        session_check_row.addWidget(self.session_check_url_input, stretch=1)
        layout.addLayout(session_check_row)

        # --- Perfiles de escaneo (reusables entre proyectos) ---
        self._profile_store = ScanProfileStore()
        self._profile_config: ActiveScanConfig | None = self._profile_store.get_config(
            "Equilibrado (por defecto)"
        )
        profile_row = QHBoxLayout()
        self.profile_combo = QComboBox()
        self.profile_combo.setToolTip(
            "Perfil de escaneo activo: que reglas y limites usar. Se reusa entre proyectos."
        )
        apply_profile_btn = QPushButton("Aplicar")
        apply_profile_btn.clicked.connect(self._apply_profile)
        save_profile_btn = QPushButton("Guardar como...")
        save_profile_btn.clicked.connect(self._save_profile)
        delete_profile_btn = QPushButton("Borrar")
        delete_profile_btn.setObjectName("SecondaryButton")
        delete_profile_btn.clicked.connect(self._delete_profile)
        profile_row.addWidget(QLabel("Perfil de escaneo:"))
        profile_row.addWidget(self.profile_combo)
        profile_row.addWidget(apply_profile_btn)
        profile_row.addWidget(save_profile_btn)
        profile_row.addWidget(delete_profile_btn)
        profile_row.addStretch(1)
        layout.addLayout(profile_row)
        self._reload_profiles()

        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #a9adc1;")
        layout.addWidget(self.status_label)

        self.severity_badges = SeverityBadgeRow()
        layout.addWidget(self.severity_badges)

        chains_card, chains_layout = _card("Cadenas de ataque (combina hallazgos ya guardados, no escanea de nuevo)")
        chains_row = QHBoxLayout()
        self.chains_btn = QPushButton("Buscar cadenas de ataque")
        self.chains_btn.setToolTip(
            "Combina hallazgos que ya estan guardados en esta lista y que, "
            "juntos en el mismo host, forman un impacto mayor (ej. XSS + "
            "cookie sin HttpOnly = secuestro de sesion). No envia ninguna "
            "solicitud nueva."
        )
        self.chains_btn.clicked.connect(self._run_find_chains)
        chains_row.addWidget(self.chains_btn)
        chains_row.addStretch(1)
        chains_layout.addLayout(chains_row)
        self.chains_view = QPlainTextEdit()
        self.chains_view.setReadOnly(True)
        self.chains_view.setMaximumHeight(110)
        self.chains_view.setPlaceholderText(
            "Sin buscar todavia. Corre un escaneo pasivo/activo primero para tener hallazgos que combinar."
        )
        chains_layout.addWidget(self.chains_view)

        self.chains_graph_label = QLabel("Grafo visual")
        self.chains_graph_label.setObjectName("CardCaption")
        chains_layout.addWidget(self.chains_graph_label)
        self.chains_graph = AttackChainGraphView()
        chains_layout.addWidget(self.chains_graph)
        layout.addWidget(chains_card)

        noise_card, noise_layout = _card(
            "Ruido repetido (reduccion de falsos positivos: agrupa hallazgos NEW idénticos en muchas URLs)"
        )
        noise_row = QHBoxLayout()
        self.noise_btn = QPushButton("Detectar ruido repetido")
        self.noise_btn.setToolTip(
            "Agrupa hallazgos NUEVOS, no confirmados (POTENTIAL/INFORMATIVE), que tienen "
            "exactamente la misma regla y la misma evidencia en muchas URLs distintas: "
            "candidatos a revisar y descartar en bloque en vez de uno por uno. No decide "
            "nada por si solo - el analista elige que grupo marcar y como."
        )
        self.noise_btn.clicked.connect(self._run_detect_noise)
        self.noise_dismiss_btn = QPushButton("Marcar grupo seleccionado como falso positivo")
        self.noise_dismiss_btn.setEnabled(False)
        self.noise_dismiss_btn.clicked.connect(self._dismiss_selected_noise_group)
        noise_row.addWidget(self.noise_btn)
        noise_row.addWidget(self.noise_dismiss_btn)
        noise_row.addStretch(1)
        noise_layout.addLayout(noise_row)
        self.noise_list = QListWidget()
        self.noise_list.setMaximumHeight(110)
        self.noise_list.itemSelectionChanged.connect(
            lambda: self.noise_dismiss_btn.setEnabled(self.noise_list.currentItem() is not None)
        )
        noise_layout.addWidget(self.noise_list)
        layout.addWidget(noise_card)
        self._noise_groups: list[NoiseSuspectGroup] = []

        # --- Busqueda y filtros (la logica vive en core.filters) ---
        filter_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar en titulo, regla, URL o evidencia...")
        self.search_input.setClearButtonEnabled(True)
        self.severity_filter = QComboBox()
        for label, value in _SEVERITY_FILTERS:
            self.severity_filter.addItem(label, value)
        self.status_filter = QComboBox()
        for label, value in _STATUS_FILTERS:
            self.status_filter.addItem(label, value)
        self.engine_filter = QComboBox()
        self.engine_filter.addItem("Todos los motores", "")
        self.filter_count_label = QLabel("")
        self.filter_count_label.setObjectName("CardCaption")
        filter_row.addWidget(self.search_input, stretch=1)
        filter_row.addWidget(self.severity_filter)
        filter_row.addWidget(self.status_filter)
        filter_row.addWidget(self.engine_filter)
        filter_row.addWidget(self.filter_count_label)
        layout.addLayout(filter_row)

        self._filter_debounce = QTimer(self)
        self._filter_debounce.setSingleShot(True)
        self._filter_debounce.setInterval(200)
        self._filter_debounce.timeout.connect(self.refresh)
        self.search_input.textChanged.connect(self._filter_debounce.start)
        self.severity_filter.currentIndexChanged.connect(self.refresh)
        self.status_filter.currentIndexChanged.connect(self.refresh)
        self.engine_filter.currentIndexChanged.connect(self.refresh)

        splitter = QSplitter()
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            ["Motor", "Severidad", "Confianza", "Titulo", "OWASP / CWE", "Metodo", "URL", "Estado"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._show_selected_detail)
        # Sin esto, el splitter le da a la tabla (8 columnas: Motor/
        # Severidad/Confianza/Titulo/OWASP/Metodo/URL/Estado) un ancho
        # inicial minusculo (QSplitter.setSizes() no sirve aca: no hay
        # geometria real todavia durante __init__, asi que se ignora).
        # Con un minimo garantizado se ven al menos varias columnas
        # sin que el usuario tenga que arrastrar el divisor primero.
        self.table.setMinimumWidth(650)
        splitter.addWidget(self.table)

        # El panel de detalle acumulo muchas secciones a lo largo del
        # proyecto (notas, evidencia, tickets, CVSS...) y sin un
        # QScrollArea, Qt las comprimia todas para que entraran en la
        # altura disponible del splitter - el mismo bug que afecto al
        # Proxy antes (ver tools/audit_button_stretch.py): el resultado
        # era texto superpuesto en vez de una barra de scroll.
        detail_container = QWidget()
        detail_outer_layout = QVBoxLayout(detail_container)
        detail_outer_layout.setContentsMargins(0, 0, 0, 0)
        detail_scroll_area = QScrollArea()
        detail_scroll_area.setWidgetResizable(True)
        detail_scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        detail_scroll_content = QWidget()
        detail_layout = QVBoxLayout(detail_scroll_content)
        detail_scroll_area.setWidget(detail_scroll_content)
        detail_outer_layout.addWidget(detail_scroll_area)
        self.detail_view = QPlainTextEdit()
        self.detail_view.setReadOnly(True)
        detail_layout.addWidget(self.detail_view)

        evidence_label = QLabel("Centro de evidencias: estado y notas del analista")
        evidence_label.setObjectName("SectionTitle")
        detail_layout.addWidget(evidence_label)

        status_row = QHBoxLayout()
        self.finding_status_combo = QComboBox()
        self.finding_status_combo.addItems([s.value for s in FindingStatus])
        save_status_btn = QPushButton("Guardar estado y notas")
        save_status_btn.clicked.connect(self._save_finding_status)
        self.retest_btn = QPushButton("Reverificar")
        self.retest_btn.setToolTip(
            "Reenvia la solicitud que origino este hallazgo y vuelve a correr su motor "
            "para ver si sigue presente. Marca 'resolved' si ya no aparece. "
            "Solo para hallazgos pasivos/activos con solicitud de origen."
        )
        self.retest_btn.clicked.connect(self._retest_selected)
        status_row.addWidget(QLabel("Estado:"))
        status_row.addWidget(self.finding_status_combo)
        status_row.addWidget(save_status_btn)
        status_row.addWidget(self.retest_btn)
        status_row.addStretch(1)
        detail_layout.addLayout(status_row)

        self.notes_edit = QPlainTextEdit()
        self.notes_edit.setPlaceholderText("Notas del analista (por que se confirmo/descarto este hallazgo)...")
        self.notes_edit.setMaximumHeight(80)
        detail_layout.addWidget(self.notes_edit)

        evidence_img_row = QHBoxLayout()
        self.paste_image_btn = QPushButton("Pegar captura (Ctrl+V)")
        self.paste_image_btn.setToolTip(
            "Pega una captura de pantalla desde el portapapeles como evidencia. "
            "Aparece en el informe PDF de este hallazgo."
        )
        self.paste_image_btn.clicked.connect(self._paste_evidence_image)
        self.delete_image_btn = QPushButton("Quitar captura seleccionada")
        self.delete_image_btn.setObjectName("SecondaryButton")
        self.delete_image_btn.clicked.connect(self._delete_evidence_image)
        evidence_img_row.addWidget(self.paste_image_btn)
        evidence_img_row.addWidget(self.delete_image_btn)
        evidence_img_row.addStretch(1)
        detail_layout.addLayout(evidence_img_row)

        self.evidence_images_list = QListWidget()
        self.evidence_images_list.setViewMode(QListWidget.ViewMode.IconMode)
        self.evidence_images_list.setIconSize(QSize(120, 90))
        self.evidence_images_list.setMaximumHeight(120)
        self.evidence_images_list.setResizeMode(QListWidget.ResizeMode.Adjust)
        detail_layout.addWidget(self.evidence_images_list)

        ticket_label = QLabel("Crear ticket en GitHub/Jira")
        ticket_label.setObjectName("SectionTitle")
        detail_layout.addWidget(ticket_label)
        ticket_row = QHBoxLayout()
        self.ticket_service_combo = QComboBox()
        self.ticket_service_combo.addItem("GitHub Issue", "github")
        self.ticket_service_combo.addItem("Jira Issue", "jira")
        self.create_ticket_btn = QPushButton("Crear ticket")
        self.create_ticket_btn.clicked.connect(self._create_ticket)
        self.refresh_license_state()
        configure_btn = QPushButton("Configurar...")
        configure_btn.setObjectName("SecondaryButton")
        configure_btn.clicked.connect(self._open_integrations_dialog)
        ticket_row.addWidget(self.ticket_service_combo)
        ticket_row.addWidget(self.create_ticket_btn)
        ticket_row.addWidget(configure_btn)
        ticket_row.addStretch(1)
        detail_layout.addLayout(ticket_row)

        cvss_label = QLabel("Calculadora CVSS 3.1")
        cvss_label.setObjectName("SectionTitle")
        detail_layout.addWidget(cvss_label)

        cvss_row = QHBoxLayout()
        self._cvss_combos: dict[str, QComboBox] = {}
        for metric in cvss_module.METRIC_ORDER:
            combo = QComboBox()
            for value, label in cvss_module.VALUE_LABELS[metric].items():
                combo.addItem(label, value)
            combo.currentIndexChanged.connect(self._update_cvss_preview)
            self._cvss_combos[metric] = combo
            cvss_row.addWidget(QLabel(f"{metric}:"))
            cvss_row.addWidget(combo)
        detail_layout.addLayout(cvss_row)

        cvss_result_row = QHBoxLayout()
        self.cvss_result_label = QLabel("Puntaje: -")
        self.cvss_save_btn = QPushButton("Guardar CVSS")
        self.cvss_save_btn.setEnabled(False)
        self.cvss_save_btn.clicked.connect(self._save_cvss)
        cvss_result_row.addWidget(self.cvss_result_label, stretch=1)
        cvss_result_row.addWidget(self.cvss_save_btn)
        detail_layout.addLayout(cvss_result_row)

        splitter.addWidget(detail_container)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)
        splitter.setMinimumHeight(420)
        layout.addWidget(splitter, stretch=1)

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self._update_enabled_state()
        self._reload_session_check_profiles()
        self.refresh()

    def _reload_session_check_profiles(self) -> None:
        self.session_check_profile_combo.clear()
        self.session_check_profile_combo.addItem("Sin reverificacion", None)
        if self.project is None:
            return
        for profile in self.project.list_auth_profiles():
            self.session_check_profile_combo.addItem(profile.name, profile.id)

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.passive_scan_btn.setEnabled(enabled)
        self.active_scan_btn.setEnabled(enabled)
        self.refresh_btn.setEnabled(enabled)
        self.chains_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    def _set_scan_buttons_enabled(self, enabled: bool) -> None:
        self.passive_scan_btn.setEnabled(enabled)
        self.active_scan_btn.setEnabled(enabled)

    def _run_passive_scan(self) -> None:
        if self.project is None:
            return
        self._set_scan_buttons_enabled(False)
        self.status_label.setText("Escaneando historial (pasivo)...")
        self._passive_worker = _PassiveScanWorker(self.project)
        self._passive_worker.finished_ok.connect(self._on_passive_scan_done)
        self._passive_worker.finished_error.connect(self._on_scan_error)
        self._passive_worker.start()

    def _run_active_scan(self) -> None:
        if self.project is None:
            return
        include_mutating = self.include_mutating_checkbox.isChecked()
        if include_mutating:
            confirm = QMessageBox.question(
                self, "Confirmar",
                "Vas a enviar solicitudes de prueba a endpoints POST/PUT/DELETE. "
                "Aunque los payloads no son destructivos, esto puede tener efectos "
                "secundarios si el endpoint cambia estado (ej. crear registros). "
                "¿Continuar?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return

        enable_smuggling = self.smuggling_checkbox.isChecked()
        if enable_smuggling:
            confirm = QMessageBox.question(
                self, "Confirmar",
                "La prueba de HTTP Request Smuggling abre conexiones nuevas y propias "
                "contra el objetivo real (no contra un laboratorio local) y mide si se "
                "quedan esperando bytes que nunca llegan. No envia payloads de contrabando "
                "reales contra otros usuarios, pero en un servidor realmente vulnerable "
                "puede dejar una solicitud a medio procesar en el back-end hasta que este "
                "la descarte por su propio timeout. ¿Continuar?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return

        # Parte del perfil activo (que reglas, limites) y aplica encima las
        # dos opciones con confirmacion propia (mutantes / smuggling).
        config = dataclasses.replace(
            self._profile_config or ActiveScanConfig(),
            include_mutating_methods=include_mutating, enable_http_smuggling=enable_smuggling,
        )
        session_check_url = self.session_check_url_input.text().strip()
        session_check_profile_id = self.session_check_profile_combo.currentData()
        session_check_headers = {}
        if session_check_url and session_check_profile_id is not None:
            profile = next(
                (p for p in self.project.list_auth_profiles() if p.id == session_check_profile_id), None
            )
            session_check_headers = profile.headers if profile is not None else {}
        else:
            session_check_url = ""  # sin perfil elegido, no tiene sentido reverificar nada

        self._set_scan_buttons_enabled(False)
        self.status_label.setText(
            "Escaneando activamente (SQLi/XSS/SSRF/manipulacion de ID)..."
        )
        self._active_worker = _ActiveScanWorker(self.project, config, session_check_url, session_check_headers)
        self._active_worker.finished_ok.connect(self._on_active_scan_done)
        self._active_worker.finished_error.connect(self._on_scan_error)
        self._active_worker.start()

    def _on_passive_scan_done(self, total: int, errors: list) -> None:
        self._set_scan_buttons_enabled(True)
        message = f"Escaneo pasivo completo: {total} hallazgo(s) guardado(s)."
        if errors:
            message += f" {len(errors)} transaccion(es) no se pudieron escanear (ver detalle)."
        self.status_label.setText(message)
        if self.project is not None:
            self.project.record_scan_snapshot()
        self.refresh()
        if errors:
            QMessageBox.warning(
                self, "Algunas transacciones no se pudieron escanear",
                "El resto del historial se escaneo igual. Detalle:\n\n" + "\n".join(errors[:20]),
            )

    def _on_active_scan_done(self, total: int, errors: list) -> None:
        self._set_scan_buttons_enabled(True)
        message = f"Escaneo activo completo: {total} hallazgo(s) guardado(s)."
        if errors:
            message += f" {len(errors)} transaccion(es) no se pudieron escanear (ver detalle)."
        self.status_label.setText(message)
        if self.project is not None:
            self.project.record_scan_snapshot()
        self.refresh()
        if errors:
            QMessageBox.warning(
                self, "Algunas transacciones no se pudieron escanear",
                "El resto del historial se escaneo igual. Detalle:\n\n" + "\n".join(errors[:20]),
            )

    def _on_scan_error(self, message: str) -> None:
        self._set_scan_buttons_enabled(True)
        self.status_label.setText("")
        QMessageBox.warning(self, "Error en el escaneo", message)

    # --- Cadenas de ataque ------------------------------------------------
    def _run_find_chains(self) -> None:
        if self.project is None:
            return
        chains = self.project.find_attack_chains()
        if not chains:
            self.chains_view.setPlainText(
                "No se encontro ninguna combinacion conocida entre los hallazgos guardados."
            )
            self.chains_graph.set_chains([])
            return

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
        # Mas solido primero (confianza alta), y dentro de eso lo mas grave:
        # una cadena de hallazgos CONFIRMED merece mirarse antes que una
        # critica pero armada con dos heuristicas POTENTIAL.
        confidence_order = {"confirmed": 0, "high_confidence": 1, "potential": 2, "informative": 3}
        _confidence_label = {
            "confirmed": "CONFIRMADA", "high_confidence": "confianza alta",
            "potential": "POTENCIAL (eslabon mas debil heuristico)", "informative": "informativa",
        }
        chains = sorted(
            chains,
            key=lambda c: (confidence_order.get(c.confidence, 9), severity_order.get(c.severity, 99)),
        )
        self.chains_graph.set_chains(chains)

        blocks = []
        for chain in chains:
            arrow = "\n      |\n      v\n".join(
                f"  [{i + 1}] {finding.title}  ({finding.rule_id})  -  {finding.url}"
                for i, finding in enumerate(chain.findings)
            )
            conf = _confidence_label.get(chain.confidence, chain.confidence)
            hosts = getattr(chain, "hosts", None) or []
            if len(hosts) > 1:
                scope_text = f"sitio: {chain.host}  -  entre subdominios: {', '.join(hosts)}"
            else:
                scope_text = f"host: {chain.host}"
            blocks.append(
                f"=== [{chain.severity.upper()} / evidencia: {conf}] {chain.name}  ({scope_text}) ===\n"
                f"{arrow}\n"
                f"  => IMPACTO: {chain.impact}\n"
            )
        self.chains_view.setPlainText("\n".join(blocks))

    def _run_detect_noise(self) -> None:
        if self.project is None:
            return
        self._noise_groups = self.project.detect_noise_suspects()
        self.noise_list.clear()
        if not self._noise_groups:
            self.noise_list.addItem("Sin grupos de ruido repetido (nada NEW se repite 5+ veces identico).")
            self.noise_dismiss_btn.setEnabled(False)
            return
        for group in self._noise_groups:
            item = QListWidgetItem(
                f"[{group.rule_id}] x{group.count} en {len(group.affected_urls)} URLs distintas - "
                f"\"{group.evidence[:80]}\""
            )
            self.noise_list.addItem(item)

    def _dismiss_selected_noise_group(self) -> None:
        if self.project is None:
            return
        row = self.noise_list.currentRow()
        if row < 0 or row >= len(self._noise_groups):
            return
        group = self._noise_groups[row]
        confirm = QMessageBox.question(
            self, "Confirmar",
            f"¿Marcar los {group.count} hallazgos de este grupo (regla {group.rule_id}) "
            "como falso positivo? Esto no borra nada, solo cambia su estado.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self.project.bulk_set_finding_status(
            group.finding_ids, FindingStatus.FALSE_POSITIVE,
            "Descartado en bloque: ruido repetido identico en multiples URLs.",
        )
        self._run_detect_noise()
        self.refresh()

    def refresh(self) -> None:
        self.table.setRowCount(0)
        if self.project is None:
            self.severity_badges.set_counts({})
            return
        all_findings = self.project.list_findings()

        # Las insignias muestran el total del proyecto; la tabla, lo filtrado.
        counts: dict[str, int] = {}
        for f in all_findings:
            severity = f.severity.value if hasattr(f.severity, "value") else f.severity
            counts[severity] = counts.get(severity, 0) + 1
        self.severity_badges.set_counts(counts)
        self._sync_engine_filter(all_findings)

        flt = self._current_filter()
        findings = [f for f in all_findings if matches_finding(f, flt)]
        self.filter_count_label.setText(
            f"{len(findings)} de {len(all_findings)}" if flt.is_active() else f"{len(all_findings)} hallazgo(s)"
        )

        if self.group_checkbox.isChecked():
            self._populate_grouped(findings)
        else:
            self._populate_flat(findings)

    def _current_filter(self) -> FindingFilter:
        severity = self.severity_filter.currentData() or ""
        return FindingFilter(
            text=self.search_input.text(),
            severities={severity} if severity else set(),
            status=self.status_filter.currentData() or "",
            engine=self.engine_filter.currentData() or "",
        )

    def _sync_engine_filter(self, findings) -> None:
        """La lista de motores se arma con los que de verdad aparecen en el
        proyecto (pasivo, activo, cve_correlation, api, js...)."""
        engines = sorted({f.engine for f in findings if f.engine})
        current = self.engine_filter.currentData() or ""
        present = [self.engine_filter.itemData(i) for i in range(1, self.engine_filter.count())]
        if present == engines:
            return
        self.engine_filter.blockSignals(True)
        self.engine_filter.clear()
        self.engine_filter.addItem("Todos los motores", "")
        for engine in engines:
            self.engine_filter.addItem(engine, engine)
        index = self.engine_filter.findData(current)
        self.engine_filter.setCurrentIndex(index if index >= 0 else 0)
        self.engine_filter.blockSignals(False)

    def _populate_flat(self, findings) -> None:
        for finding in findings:
            row = self.table.rowCount()
            self.table.insertRow(row)
            engine_item = QTableWidgetItem(finding.engine)
            engine_item.setData(Qt.ItemDataRole.UserRole, ("finding", finding))
            self.table.setItem(row, 0, engine_item)
            self.table.setItem(row, 1, _severity_badge_item(finding.severity.value))
            self.table.setItem(row, 2, QTableWidgetItem(finding.confidence.value))
            self.table.setItem(row, 3, QTableWidgetItem(finding.title))
            self.table.setItem(row, 4, _owasp_item(finding.rule_id, finding.category))
            self.table.setItem(row, 5, QTableWidgetItem(finding.method))
            self.table.setItem(row, 6, QTableWidgetItem(finding.url))
            self.table.setItem(row, 7, QTableWidgetItem(finding.status.value))

    def _populate_grouped(self, findings) -> None:
        for group in group_findings(findings):
            row = self.table.rowCount()
            self.table.insertRow(row)
            engine_item = QTableWidgetItem(f"({group.count} hallazgos)")
            engine_item.setData(Qt.ItemDataRole.UserRole, ("group", group))
            self.table.setItem(row, 0, engine_item)
            self.table.setItem(row, 1, _severity_badge_item(group.severity))
            self.table.setItem(row, 2, QTableWidgetItem(group.confidence))
            self.table.setItem(row, 3, QTableWidgetItem(group.title))
            self.table.setItem(row, 4, _owasp_item(group.rule_id, group.category))
            self.table.setItem(row, 5, QTableWidgetItem(""))
            urls_preview = ", ".join(group.affected_urls[:3]) + (
                f" (+{len(group.affected_urls) - 3} mas)" if len(group.affected_urls) > 3 else ""
            )
            self.table.setItem(row, 6, QTableWidgetItem(urls_preview))
            self.table.setItem(row, 7, QTableWidgetItem(""))

    def _selected_finding(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        if item is None:
            return None
        kind, payload = item.data(Qt.ItemDataRole.UserRole) or (None, None)
        return payload if kind == "finding" else None

    def _show_selected_detail(self) -> None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        if item is None:
            return
        kind, payload = item.data(Qt.ItemDataRole.UserRole) or (None, None)

        if kind == "group":
            group = payload
            lines = [
                f"Regla: {group.rule_id}  ({group.count} hallazgos agrupados)",
                f"Severidad: {group.severity}   Confianza: {group.confidence}",
                f"Categoria: {group.category}",
                "",
                "Rutas afectadas:",
                *[f"  - {u}" for u in group.affected_urls],
                "",
                "Desmarca 'Agrupar duplicados' para editar el estado de cada hallazgo individual.",
            ]
            self.detail_view.setPlainText("\n".join(lines))
            self.notes_edit.setPlainText("")
            self.finding_status_combo.setEnabled(False)
            self._refresh_evidence_images(None)
            self._cvss_finding_id = None
            self.cvss_save_btn.setEnabled(False)
            return

        finding = payload
        if finding is None:
            return
        self.finding_status_combo.setEnabled(True)
        self._refresh_evidence_images(finding.id)
        self._load_cvss(finding.id)
        classification = classify(finding.rule_id)
        lines = [
            f"Motor: {finding.engine}   Regla: {finding.rule_id}",
            f"Severidad: {finding.severity.value}   Confianza: {finding.confidence.value}",
            f"Categoria: {finding.category}",
        ]
        if classification is not None:
            lines.append(f"{classification.cwe_id} ({classification.cwe_name})   {classification.owasp_name}")
        lines += [
            f"URL: {finding.method} {finding.url}",
            "",
            "Evidencia:",
            finding.evidence,
            "",
            "Descripcion:",
            finding.description,
            "",
            "Recomendacion:",
            finding.recommendation,
        ]
        self.detail_view.setPlainText("\n".join(lines))
        self.notes_edit.setPlainText(finding.analyst_notes)
        index = self.finding_status_combo.findText(finding.status.value)
        if index >= 0:
            self.finding_status_combo.setCurrentIndex(index)

    def _save_finding_status(self) -> None:
        finding = self._selected_finding()
        if finding is None or self.project is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona un hallazgo individual (no un grupo).")
            return
        status = FindingStatus(self.finding_status_combo.currentText())
        self.project.set_finding_status(finding.id, status, self.notes_edit.toPlainText())
        self.status_label.setText(f"Hallazgo #{finding.id} actualizado a '{status.value}'.")
        self.refresh()

    # --- Perfiles de escaneo -------------------------------------------
    def _reload_profiles(self, select: str | None = None) -> None:
        self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        self.profile_combo.addItems(self._profile_store.names())
        if select is not None:
            index = self.profile_combo.findText(select)
            if index >= 0:
                self.profile_combo.setCurrentIndex(index)
        self.profile_combo.blockSignals(False)

    def _apply_profile(self) -> None:
        name = self.profile_combo.currentText()
        config = self._profile_store.get_config(name)
        if config is None:
            return
        self._profile_config = config
        # Sincroniza las dos opciones visibles con el perfil (sin disparar
        # sus confirmaciones: eso ocurre recien al escanear).
        for checkbox, value in (
            (self.include_mutating_checkbox, config.include_mutating_methods),
            (self.smuggling_checkbox, config.enable_http_smuggling),
        ):
            checkbox.blockSignals(True)
            checkbox.setChecked(value)
            checkbox.blockSignals(False)
        enabled = [n[len("enable_"):] for n in vars(config) if n.startswith("enable_") and getattr(config, n)]
        self.status_label.setText(f"Perfil '{name}' aplicado: {len(enabled)} familias de reglas activas.")

    def _current_config_from_ui(self) -> ActiveScanConfig:
        return dataclasses.replace(
            self._profile_config or ActiveScanConfig(),
            include_mutating_methods=self.include_mutating_checkbox.isChecked(),
            enable_http_smuggling=self.smuggling_checkbox.isChecked(),
        )

    def _save_profile(self) -> None:
        name, ok = QInputDialog.getText(self, "Guardar perfil de escaneo", "Nombre del perfil:")
        if not ok or not name.strip():
            return
        try:
            self._profile_store.save_profile(name, self._current_config_from_ui())
        except ValueError as exc:
            QMessageBox.warning(self, "No se pudo guardar", str(exc))
            return
        self._reload_profiles(select=name.strip())
        self.status_label.setText(f"Perfil '{name.strip()}' guardado.")

    def _delete_profile(self) -> None:
        name = self.profile_combo.currentText()
        if self._profile_store.is_builtin(name):
            QMessageBox.information(self, "Perfil integrado", "Los perfiles integrados no se pueden borrar.")
            return
        if QMessageBox.question(self, "Borrar perfil", f"¿Borrar el perfil '{name}'?") != QMessageBox.StandardButton.Yes:
            return
        self._profile_store.delete_profile(name)
        self._reload_profiles()
        self.status_label.setText(f"Perfil '{name}' borrado.")

    # --- Capturas de evidencia -----------------------------------------
    def _refresh_evidence_images(self, finding_id: int | None) -> None:
        self.evidence_images_list.clear()
        self._evidence_finding_id = finding_id
        enabled = finding_id is not None and self.project is not None
        self.paste_image_btn.setEnabled(enabled)
        self.delete_image_btn.setEnabled(enabled)
        if not enabled:
            return
        for image in self.project.list_evidence_images(finding_id):
            pixmap = QPixmap()
            pixmap.loadFromData(image.image_png, "PNG")
            item = QListWidgetItem(QIcon(pixmap), image.caption or f"#{image.id}")
            item.setData(Qt.ItemDataRole.UserRole, image.id)
            self.evidence_images_list.addItem(item)

    def _paste_evidence_image(self) -> None:
        if self.project is None or getattr(self, "_evidence_finding_id", None) is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona un hallazgo individual primero.")
            return
        image = QGuiApplication.clipboard().image()
        if image.isNull():
            QMessageBox.information(
                self, "Sin imagen", "El portapapeles no tiene una imagen. Copia una captura (ej. con Recorte) y reintenta."
            )
            return
        buffer = QBuffer()
        buffer.open(QBuffer.OpenModeFlag.WriteOnly)
        image.save(buffer, "PNG")
        caption, ok = QInputDialog.getText(self, "Captura de evidencia", "Descripcion (opcional):")
        if not ok:
            return
        self.project.add_evidence_image(self._evidence_finding_id, bytes(buffer.data()), caption=caption.strip())
        self._refresh_evidence_images(self._evidence_finding_id)
        self.status_label.setText("Captura adjuntada al hallazgo.")

    def _delete_evidence_image(self) -> None:
        item = self.evidence_images_list.currentItem()
        if item is None or self.project is None:
            return
        self.project.delete_evidence_image(item.data(Qt.ItemDataRole.UserRole))
        self._refresh_evidence_images(getattr(self, "_evidence_finding_id", None))

    def _retest_selected(self) -> None:
        finding = self._selected_finding()
        if finding is None or self.project is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona un hallazgo individual (no un grupo).")
            return
        self.retest_btn.setEnabled(False)
        self.status_label.setText(f"Reverificando hallazgo #{finding.id} (reenviando su solicitud)...")
        self._retest_worker = _RetestWorker(self.project, finding.id)
        self._retest_worker.finished_ok.connect(self._on_retest_done)
        self._retest_worker.finished_error.connect(self._on_retest_error)
        self._retest_worker.start()

    def _on_retest_done(self, outcome: str, detail: str) -> None:
        self.retest_btn.setEnabled(True)
        self.status_label.setText(f"Reverificacion: {detail}")
        self.refresh()

    def _on_retest_error(self, message: str) -> None:
        self.retest_btn.setEnabled(True)
        self.status_label.setText("")
        QMessageBox.warning(self, "Error al reverificar", message)

    def _open_integrations_dialog(self) -> None:
        dialog = IntegrationsDialog(self._credential_store, parent=self)
        dialog.exec()

    def refresh_license_state(self) -> None:
        """Crear tickets en GitHub/Jira es una funcion Pro (ver
        core.licensing): sin una licencia valida el boton queda
        deshabilitado y explica por que."""
        unlocked = is_pro_unlocked()
        self.create_ticket_btn.setEnabled(unlocked)
        if unlocked:
            self.create_ticket_btn.setToolTip("")
        else:
            self.create_ticket_btn.setToolTip(
                "Funcion Pro: activa una licencia (boton 'Pro' arriba a la izquierda) para "
                "crear tickets en GitHub/Jira."
            )

    def _create_ticket(self) -> None:
        # Segunda barrera, por si algo llama a esto con el boton deshabilitado.
        if not is_pro_unlocked():
            QMessageBox.information(
                self, "Funcion Pro",
                "Crear tickets en GitHub/Jira es una funcion Pro. Activa una licencia con el boton "
                "'Pro' (arriba a la izquierda).",
            )
            return
        finding = self._selected_finding()
        if finding is None or self.project is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona un hallazgo individual (no un grupo).")
            return
        service = self.ticket_service_combo.currentData()
        config = self._credential_store.get(service)
        if not config:
            QMessageBox.warning(
                self, "Falta configurar",
                "Primero configura las credenciales de GitHub/Jira (boton 'Configurar...').",
            )
            return
        self.create_ticket_btn.setEnabled(False)
        self.status_label.setText(f"Creando ticket en {self.ticket_service_combo.currentText()}...")
        self._ticket_worker = _CreateTicketWorker(self.project, finding.id, service, config)
        self._ticket_worker.finished_ok.connect(self._on_ticket_done)
        self._ticket_worker.finished_error.connect(self._on_ticket_error)
        self._ticket_worker.start()

    def _on_ticket_done(self, ok: bool, url: str, error: str) -> None:
        self.refresh_license_state()
        if ok:
            self.status_label.setText(f"Ticket creado: {url}")
            QMessageBox.information(self, "Ticket creado", f"Se creo el ticket correctamente:\n\n{url}")
            self.refresh()
        else:
            self.status_label.setText("")
            QMessageBox.warning(self, "Error al crear el ticket", error)

    def _on_ticket_error(self, message: str) -> None:
        self.refresh_license_state()
        self.status_label.setText("")
        QMessageBox.warning(self, "Error al crear el ticket", message)

    def _current_cvss_metrics(self) -> dict[str, str]:
        return {metric: combo.currentData() for metric, combo in self._cvss_combos.items()}

    def _load_cvss(self, finding_id: int) -> None:
        self._cvss_finding_id = finding_id
        self.cvss_save_btn.setEnabled(True)
        vector = self.project.get_cvss(finding_id) if self.project is not None else None
        metrics = cvss_module.parse_vector(vector) if vector else dict(cvss_module.DEFAULT_METRICS)
        for metric, combo in self._cvss_combos.items():
            index = combo.findData(metrics[metric])
            if index >= 0:
                combo.blockSignals(True)
                combo.setCurrentIndex(index)
                combo.blockSignals(False)
        self._update_cvss_preview()

    def _update_cvss_preview(self) -> None:
        if not hasattr(self, "_cvss_combos"):
            return
        vector = cvss_module.build_vector(self._current_cvss_metrics())
        result = cvss_module.compute_base_score(vector)
        self.cvss_result_label.setText(
            f"Puntaje: {result.score} ({result.severity})  -  {result.vector}"
        )

    def _save_cvss(self) -> None:
        if self._cvss_finding_id is None or self.project is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona un hallazgo individual (no un grupo).")
            return
        vector = cvss_module.build_vector(self._current_cvss_metrics())
        self.project.set_cvss(self._cvss_finding_id, vector)
        self.status_label.setText(f"CVSS guardado para el hallazgo #{self._cvss_finding_id}: {vector}")


def _qcolor(hex_str: str):
    from PySide6.QtGui import QColor

    return QColor(hex_str)


def _owasp_item(rule_id: str, category: str) -> QTableWidgetItem:
    """Celda OWASP/CWE: 'A03 · CWE-89' si el rule_id esta clasificado;
    si no, la categoria interna como respaldo."""
    classification = classify(rule_id)
    if classification is None:
        return QTableWidgetItem(category)
    item = QTableWidgetItem(f"{classification.owasp_id} · {classification.cwe_id}")
    item.setToolTip(f"{classification.cwe_name}\n{classification.owasp_name}")
    return item


def _severity_badge_item(severity: str) -> QTableWidgetItem:
    """Celda de severidad con aspecto de insignia (fondo tenue del color
    de esa severidad + texto en negrita del mismo color), en vez de solo
    texto coloreado sobre el fondo plano de la tabla.
    """
    item = QTableWidgetItem(severity.upper())
    color_hex = _SEVERITY_COLORS.get(severity, "#e4e6ec")
    item.setForeground(_qcolor(color_hex))
    item.setBackground(_qcolor(f"#2a{color_hex[1:]}"))  # ~16% de opacidad (ARGB de 8 digitos)
    font = item.font()
    font.setBold(True)
    item.setFont(font)
    return item
