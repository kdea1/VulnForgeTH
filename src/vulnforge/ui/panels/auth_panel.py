"""Panel Autenticacion: perfiles de usuario/rol, verificacion de sesion,
y comparacion de permisos entre dos identidades (seccion 11).

Los encabezados de cada perfil se muestran siempre redactados en la
tabla (ver `redact_headers`); el valor crudo solo existe en el campo
del formulario mientras se esta escribiendo, y nunca se vuelve a
mostrar una vez guardado el perfil.
"""
from __future__ import annotations

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.auth.comparison import PermissionComparisonResult, build_access_difference_finding, compare_profiles_on_request
from vulnforge.core.auth.oauth_flow import (
    OAuthTokenResult,
    fetch_client_credentials_token,
    run_authorization_code_flow,
)
from vulnforge.core.auth.profile_builder import AUTH_TYPES, build_auth_headers
from vulnforge.core.auth.session_check import SessionCheckResult, check_session_still_valid
from vulnforge.core.http_client import redact_headers
from vulnforge.core.project_manager import OpenProject
from vulnforge.ui.theme import SEVERITY_COLORS
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.status_colors import status_color, status_pill_style

_OK_GREEN = "#4caf50"


def _cell(text: str, color: str | None = None, bold: bool = False) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    if color:
        item.setForeground(QColor(color))
    if bold:
        font = item.font()
        font.setBold(True)
        item.setFont(font)
    return item


class _SessionCheckWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, url: str, headers: dict, parent=None):
        super().__init__(parent)
        self.project = project
        self.url = url
        self.headers = headers

    def run(self) -> None:
        try:
            result = check_session_still_valid(self.url, self.headers, self.project.scope_manager())
            self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class _CompareWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, kwargs: dict, parent=None):
        super().__init__(parent)
        self.project = project
        self.kwargs = kwargs

    def run(self) -> None:
        try:
            result = compare_profiles_on_request(scope_manager=self.project.scope_manager(), **self.kwargs)
            self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class _OAuthWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, grant_type: str, kwargs: dict, parent=None):
        super().__init__(parent)
        self.grant_type = grant_type
        self.kwargs = kwargs

    def run(self) -> None:
        try:
            if self.grant_type == "client_credentials":
                result = fetch_client_credentials_token(**self.kwargs)
            else:
                result = run_authorization_code_flow(**self.kwargs)
            self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class AuthPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None
        self._session_worker: _SessionCheckWorker | None = None
        self._compare_worker: _CompareWorker | None = None
        self._oauth_worker: _OAuthWorker | None = None

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        # Varias tarjetas apiladas (perfiles, OAuth2, verificacion de
        # sesion, comparacion de permisos); sin scroll se comprimen todas
        # para entrar en la ventana, igual que le paso al Proxy antes.
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        scroll_area.setWidget(scroll_content)
        outer_layout.addWidget(scroll_area)

        title = QLabel("Autenticacion")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel("Abre un proyecto para configurar perfiles de autenticacion.")
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        # --- Perfiles ---
        profiles_card, profiles_layout = _card("Perfiles de autenticacion (los valores se guardan y se muestran redactados)")

        form_row = QHBoxLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("Nombre del perfil (ej. 'Admin')")
        self.role_input = QLineEdit()
        self.role_input.setPlaceholderText("Rol (ej. 'administrador')")
        self.auth_type_combo = QComboBox()
        self.auth_type_combo.addItems(AUTH_TYPES)
        self.auth_type_combo.currentTextChanged.connect(self._update_form_fields)
        self.header_name_input = QLineEdit("Authorization")
        self.header_name_input.setPlaceholderText("Nombre del encabezado (solo custom_header)")
        self.value_input = QLineEdit()
        self.value_input.setPlaceholderText("Valor (token, cookie completa, usuario:clave, etc.)")
        self.value_input.setEchoMode(QLineEdit.EchoMode.Password)
        add_profile_btn = QPushButton("Agregar perfil")
        add_profile_btn.clicked.connect(self._add_profile)

        form_row.addWidget(self.name_input)
        form_row.addWidget(self.role_input)
        form_row.addWidget(self.auth_type_combo)
        form_row.addWidget(self.header_name_input)
        form_row.addWidget(self.value_input)
        form_row.addWidget(add_profile_btn)
        profiles_layout.addLayout(form_row)
        self._update_form_fields(self.auth_type_combo.currentText())

        # --- OAuth2 asistido: rellena el campo "Valor" de arriba -------
        oauth_row1 = QHBoxLayout()
        self.oauth_grant_combo = QComboBox()
        self.oauth_grant_combo.addItems(["client_credentials", "authorization_code"])
        self.oauth_grant_combo.currentTextChanged.connect(self._update_oauth_form_fields)
        self.oauth_token_url_input = QLineEdit()
        self.oauth_token_url_input.setPlaceholderText("Token endpoint, ej: https://idp.test/oauth/token")
        self.oauth_authorize_url_input = QLineEdit()
        self.oauth_authorize_url_input.setPlaceholderText("Authorize endpoint (solo authorization_code)")
        oauth_row1.addWidget(QLabel("OAuth2:"))
        oauth_row1.addWidget(self.oauth_grant_combo)
        oauth_row1.addWidget(self.oauth_token_url_input, stretch=1)
        oauth_row1.addWidget(self.oauth_authorize_url_input, stretch=1)
        profiles_layout.addLayout(oauth_row1)

        oauth_row2 = QHBoxLayout()
        self.oauth_client_id_input = QLineEdit()
        self.oauth_client_id_input.setPlaceholderText("client_id")
        self.oauth_client_secret_input = QLineEdit()
        self.oauth_client_secret_input.setPlaceholderText("client_secret (opcional en authorization_code)")
        self.oauth_client_secret_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.oauth_scope_input = QLineEdit()
        self.oauth_scope_input.setPlaceholderText("scope (opcional)")
        self.oauth_fetch_btn = QPushButton("Obtener token")
        self.oauth_fetch_btn.clicked.connect(self._run_oauth_flow)
        oauth_row2.addWidget(self.oauth_client_id_input)
        oauth_row2.addWidget(self.oauth_client_secret_input)
        oauth_row2.addWidget(self.oauth_scope_input)
        oauth_row2.addWidget(self.oauth_fetch_btn)
        profiles_layout.addLayout(oauth_row2)
        self.oauth_status_label = QLabel(
            "client_credentials: maquina a maquina, sin navegador. authorization_code: abre TU navegador "
            "real para que inicies sesion vos mismo - esta app nunca ve tu contrasena."
        )
        self.oauth_status_label.setWordWrap(True)
        self.oauth_status_label.setStyleSheet("color: #a9adc1;")
        profiles_layout.addWidget(self.oauth_status_label)
        self._update_oauth_form_fields(self.oauth_grant_combo.currentText())

        self.profiles_table = QTableWidget(0, 4)
        self.profiles_table.setHorizontalHeaderLabels(["Nombre", "Rol", "Tipo", "Encabezados (redactados)"])
        self.profiles_table.setMaximumHeight(160)
        self.profiles_table.setAlternatingRowColors(True)
        self.profiles_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        profiles_layout.addWidget(self.profiles_table)

        delete_row = QHBoxLayout()
        delete_profile_btn = QPushButton("Eliminar perfil seleccionado")
        delete_profile_btn.setObjectName("DangerButton")
        delete_profile_btn.clicked.connect(self._delete_selected_profile)
        delete_row.addWidget(delete_profile_btn)
        delete_row.addStretch(1)
        profiles_layout.addLayout(delete_row)
        layout.addWidget(profiles_card)

        # --- Verificar sesion ---
        session_card, session_layout = _card("Verificar si una sesion sigue viva")
        session_row = QHBoxLayout()
        self.session_profile_combo = QComboBox()
        self.session_url_input = QLineEdit()
        self.session_url_input.setPlaceholderText("URL de prueba (ej. /api/perfil)")
        self.session_check_btn = QPushButton("Verificar sesion")
        self.session_check_btn.clicked.connect(self._run_session_check)
        session_row.addWidget(self.session_profile_combo)
        session_row.addWidget(self.session_url_input, stretch=1)
        session_row.addWidget(self.session_check_btn)
        session_layout.addLayout(session_row)
        self.session_result_label = QLabel("")
        self.session_result_label.setWordWrap(True)
        session_layout.addWidget(self.session_result_label)
        layout.addWidget(session_card)

        # --- Comparar permisos ---
        compare_card, compare_layout = _card("Comparar permisos entre dos perfiles (BOLA/IDOR real entre identidades)")

        compare_row1 = QHBoxLayout()
        self.profile_a_combo = QComboBox()
        self.profile_b_combo = QComboBox()
        self.compare_method_combo = QComboBox()
        self.compare_method_combo.addItems(["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"])
        self.compare_url_input = QLineEdit()
        self.compare_url_input.setPlaceholderText("https://objetivo-autorizado.test/api/recurso/123")
        compare_row1.addWidget(QLabel("Perfil A:"))
        compare_row1.addWidget(self.profile_a_combo)
        compare_row1.addWidget(QLabel("Perfil B:"))
        compare_row1.addWidget(self.profile_b_combo)
        compare_row1.addWidget(self.compare_method_combo)
        compare_row1.addWidget(self.compare_url_input, stretch=1)
        compare_layout.addLayout(compare_row1)

        compare_row2 = QHBoxLayout()
        self.include_mutating_checkbox = QCheckBox("Incluir metodos no idempotentes (POST/PUT/DELETE)")
        compare_btn = QPushButton("Comparar")
        compare_btn.clicked.connect(self._run_comparison)
        compare_row2.addWidget(self.include_mutating_checkbox)
        compare_row2.addStretch(1)
        compare_row2.addWidget(compare_btn)
        compare_layout.addLayout(compare_row2)

        self.compare_verdict_label = QLabel("")
        self.compare_verdict_label.setWordWrap(True)
        compare_layout.addWidget(self.compare_verdict_label)

        # Lado a lado (Perfil A | Perfil B) en vez de un bloque de texto:
        # la diferencia de codigo/tamano entre identidades es justo lo que
        # hay que ver de un vistazo.
        self.compare_table = QTableWidget(0, 3)
        self.compare_table.setHorizontalHeaderLabels(["", "Perfil A", "Perfil B"])
        self.compare_table.verticalHeader().setVisible(False)
        self.compare_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.compare_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.compare_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.compare_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.compare_table.setMaximumHeight(130)
        compare_layout.addWidget(self.compare_table)
        layout.addWidget(compare_card)

        layout.addStretch(1)
        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self._update_enabled_state()
        self._refresh_profiles()

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.session_check_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    def _update_form_fields(self, auth_type: str) -> None:
        self.header_name_input.setEnabled(auth_type == "custom_header")
        self.value_input.setEnabled(auth_type != "none")

    def _update_oauth_form_fields(self, grant_type: str) -> None:
        self.oauth_authorize_url_input.setEnabled(grant_type == "authorization_code")

    # --- OAuth2 asistido -------------------------------------------------
    def _run_oauth_flow(self) -> None:
        grant_type = self.oauth_grant_combo.currentText()
        token_url = self.oauth_token_url_input.text().strip()
        client_id = self.oauth_client_id_input.text().strip()
        client_secret = self.oauth_client_secret_input.text()
        scope = self.oauth_scope_input.text().strip()
        if not token_url or not client_id:
            QMessageBox.warning(self, "Faltan datos", "Ingresa al menos el token endpoint y el client_id.")
            return

        if grant_type == "client_credentials":
            kwargs = dict(token_url=token_url, client_id=client_id, client_secret=client_secret, scope=scope)
        else:
            authorize_url = self.oauth_authorize_url_input.text().strip()
            if not authorize_url:
                QMessageBox.warning(self, "Falta el authorize endpoint", "authorization_code necesita la URL de autorizacion.")
                return
            kwargs = dict(
                authorize_url=authorize_url, token_url=token_url, client_id=client_id,
                client_secret=client_secret, scope=scope,
            )
            self.oauth_status_label.setText(
                "Se abrio tu navegador para que inicies sesion. Completa el login ahi - esta ventana espera."
            )

        self.oauth_fetch_btn.setEnabled(False)
        self._oauth_worker = _OAuthWorker(grant_type, kwargs)
        self._oauth_worker.finished_ok.connect(self._on_oauth_done)
        self._oauth_worker.finished_error.connect(self._on_oauth_error)
        self._oauth_worker.start()

    def _on_oauth_done(self, result: OAuthTokenResult) -> None:
        self.oauth_fetch_btn.setEnabled(True)
        if not result.ok:
            self.oauth_status_label.setText(f"No se pudo obtener el token: {result.error}")
            return
        self.auth_type_combo.setCurrentText("bearer")
        self.value_input.setText(result.access_token)
        self.oauth_status_label.setText(
            "Token obtenido y cargado en el campo \"Valor\" de arriba (tipo bearer). "
            "Completa nombre/rol y hace click en \"Agregar perfil\" para guardarlo."
        )

    def _on_oauth_error(self, message: str) -> None:
        self.oauth_fetch_btn.setEnabled(True)
        self.oauth_status_label.setText(f"Error: {message}")

    # --- Perfiles ----------------------------------------------------------
    def _add_profile(self) -> None:
        if self.project is None:
            return
        name = self.name_input.text().strip()
        if not name:
            QMessageBox.warning(self, "Nombre requerido", "Ingresa un nombre para el perfil.")
            return

        auth_type = self.auth_type_combo.currentText()
        try:
            headers = build_auth_headers(
                auth_type, self.value_input.text(), self.header_name_input.text().strip() or "Authorization"
            )
        except ValueError as exc:
            QMessageBox.warning(self, "Tipo invalido", str(exc))
            return

        self.project.add_auth_profile(
            name=name, role_label=self.role_input.text().strip(), auth_type=auth_type, headers=headers
        )
        self.name_input.clear()
        self.role_input.clear()
        self.value_input.clear()
        self._refresh_profiles()

    def _refresh_profiles(self) -> None:
        self.profiles_table.setRowCount(0)
        self.session_profile_combo.clear()
        self.profile_a_combo.clear()
        self.profile_b_combo.clear()
        if self.project is None:
            return

        for profile in self.project.list_auth_profiles():
            row = self.profiles_table.rowCount()
            self.profiles_table.insertRow(row)
            self.profiles_table.setItem(row, 0, QTableWidgetItem(profile.name))
            self.profiles_table.setItem(row, 1, QTableWidgetItem(profile.role_label))
            self.profiles_table.setItem(row, 2, QTableWidgetItem(profile.auth_type))
            redacted = redact_headers(profile.headers)
            headers_text = "; ".join(f"{k}: {v}" for k, v in redacted.items())
            self.profiles_table.setItem(row, 3, QTableWidgetItem(headers_text))

            self.session_profile_combo.addItem(profile.name, profile.id)
            self.profile_a_combo.addItem(profile.name, profile.id)
            self.profile_b_combo.addItem(profile.name, profile.id)

    def _delete_selected_profile(self) -> None:
        if self.project is None:
            return
        row = self.profiles_table.currentRow()
        if row < 0:
            return
        profiles = self.project.list_auth_profiles()
        if row >= len(profiles):
            return
        self.project.delete_auth_profile(profiles[row].id)
        self._refresh_profiles()

    def _profile_headers_by_id(self, profile_id) -> dict:
        if self.project is None or profile_id is None:
            return {}
        profile = next((p for p in self.project.list_auth_profiles() if p.id == profile_id), None)
        return profile.headers if profile is not None else {}

    def _profile_name_by_id(self, profile_id) -> str:
        if self.project is None or profile_id is None:
            return "?"
        profile = next((p for p in self.project.list_auth_profiles() if p.id == profile_id), None)
        return profile.name if profile is not None else "?"

    # --- Verificar sesion ----------------------------------------------
    def _run_session_check(self) -> None:
        if self.project is None:
            return
        url = self.session_url_input.text().strip()
        if not url:
            QMessageBox.warning(self, "URL requerida", "Ingresa una URL de prueba.")
            return
        headers = self._profile_headers_by_id(self.session_profile_combo.currentData())

        self.session_check_btn.setEnabled(False)
        self._set_session_result("Verificando...", SEVERITY_COLORS["informational"])
        self._session_worker = _SessionCheckWorker(self.project, url, headers)
        self._session_worker.finished_ok.connect(self._on_session_check_done)
        self._session_worker.finished_error.connect(self._on_session_check_error)
        self._session_worker.start()

    def _set_session_result(self, text: str, color: str) -> None:
        self.session_result_label.setText(text)
        self.session_result_label.setStyleSheet(status_pill_style(color))

    def _on_session_check_done(self, result: SessionCheckResult) -> None:
        self.session_check_btn.setEnabled(True)
        if result.error:
            self._set_session_result(f"Error: {result.error}", SEVERITY_COLORS["critical"])
        elif result.likely_expired:
            self._set_session_result(
                f"HTTP {result.status_code}: sesion expirada o invalida (401/403)", SEVERITY_COLORS["critical"]
            )
        else:
            self._set_session_result(
                f"HTTP {result.status_code}: sin rechazo de autenticacion "
                "(no confirma que el contenido sea el esperado; revisar manualmente)",
                _OK_GREEN,
            )

    def _on_session_check_error(self, message: str) -> None:
        self.session_check_btn.setEnabled(True)
        self._set_session_result(f"Error: {message}", SEVERITY_COLORS["critical"])

    # --- Comparar permisos ------------------------------------------------
    def _run_comparison(self) -> None:
        if self.project is None:
            return
        id_a = self.profile_a_combo.currentData()
        id_b = self.profile_b_combo.currentData()
        url = self.compare_url_input.text().strip()
        if id_a is None or id_b is None:
            QMessageBox.warning(self, "Perfiles requeridos", "Crea al menos dos perfiles para comparar.")
            return
        if id_a == id_b:
            QMessageBox.warning(self, "Perfiles iguales", "Selecciona dos perfiles distintos.")
            return
        if not url:
            QMessageBox.warning(self, "URL requerida", "Ingresa la URL del recurso a comparar.")
            return

        kwargs = dict(
            method=self.compare_method_combo.currentText(),
            url=url,
            base_headers={},
            profile_a_name=self._profile_name_by_id(id_a),
            profile_a_headers=self._profile_headers_by_id(id_a),
            profile_b_name=self._profile_name_by_id(id_b),
            profile_b_headers=self._profile_headers_by_id(id_b),
            include_mutating_methods=self.include_mutating_checkbox.isChecked(),
        )
        self.compare_table.setRowCount(0)
        self._set_compare_verdict("Comparando...", SEVERITY_COLORS["informational"])
        self._compare_worker = _CompareWorker(self.project, kwargs)
        self._compare_worker.finished_ok.connect(self._on_compare_done)
        self._compare_worker.finished_error.connect(self._on_compare_error)
        self._compare_worker.start()

    def _set_compare_verdict(self, text: str, color: str) -> None:
        self.compare_verdict_label.setText(text)
        self.compare_verdict_label.setStyleSheet(status_pill_style(color))

    def _on_compare_done(self, result: PermissionComparisonResult) -> None:
        if result.error:
            self.compare_table.setRowCount(0)
            self._set_compare_verdict(f"Error: {result.error}", SEVERITY_COLORS["critical"])
            return

        self.compare_table.setHorizontalHeaderLabels(["", result.profile_a_name, result.profile_b_name])
        self.compare_table.setRowCount(3)
        self.compare_table.setItem(0, 0, _cell("Codigo HTTP", bold=True))
        self.compare_table.setItem(0, 1, _cell(str(result.status_a), status_color(result.status_a, "")))
        self.compare_table.setItem(0, 2, _cell(str(result.status_b), status_color(result.status_b, "")))
        self.compare_table.setItem(1, 0, _cell("Tamano (bytes)", bold=True))
        self.compare_table.setItem(1, 1, _cell(str(result.length_a)))
        self.compare_table.setItem(1, 2, _cell(str(result.length_b)))
        self.compare_table.setItem(2, 0, _cell("Cuerpos identicos", bold=True))
        identical_text = "Si" if result.body_identical else "No"
        self.compare_table.setItem(2, 1, _cell(identical_text))
        self.compare_table.setItem(2, 2, _cell(identical_text))

        if result.access_differs:
            verdict = "Diferencia de autorizacion detectada"
            if self.project is not None:
                for finding in build_access_difference_finding(result):
                    self.project.record_standalone_finding(finding)
                verdict += " - se guardo un hallazgo de alta confianza en Vulnerabilidades"
            self._set_compare_verdict(verdict, SEVERITY_COLORS["critical"])
        else:
            self._set_compare_verdict("Sin diferencia de autorizacion entre los dos perfiles", _OK_GREEN)

    def _on_compare_error(self, message: str) -> None:
        self.compare_table.setRowCount(0)
        self._set_compare_verdict(f"Error: {message}", SEVERITY_COLORS["critical"])
