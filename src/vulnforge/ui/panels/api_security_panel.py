"""Panel API Security: importar especificaciones OpenAPI/Swagger,
comparar lo documentado contra lo observado en el historial, escanear
el historial buscando claves JSON sensibles, y probar un endpoint
GraphQL (deteccion + introspeccion, de solo lectura).
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.api.coverage import compute_coverage, summarize_coverage
from vulnforge.core.api.graphql_analyzer import GraphQLProbeResult, build_graphql_findings, probe_graphql_endpoint
from vulnforge.core.api.openapi_importer import OpenApiParseError, parse_openapi
from vulnforge.core.project_manager import OpenProject
from vulnforge.ui.theme import SEVERITY_COLORS
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.kv_table import make_kv_table, set_kv_rows
from vulnforge.ui.widgets.status_colors import method_color

_OK_GREEN = "#4caf50"


def _method_item(method: str) -> QTableWidgetItem:
    item = QTableWidgetItem(method)
    color = method_color(method)
    if color:
        item.setForeground(QColor(color))
        font = item.font()
        font.setBold(True)
        item.setFont(font)
    return item


def _colored_item(text: str, color: str | None) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    if color:
        item.setForeground(QColor(color))
    return item


class _ApiFindingsScanWorker(QThread):
    finished_ok = Signal(int)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, parent=None):
        super().__init__(parent)
        self.project = project

    def run(self) -> None:
        try:
            total = self.project.scan_history_for_api_findings()
            self.finished_ok.emit(total)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class _AuthEnforcementWorker(QThread):
    finished_ok = Signal(int)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, spec_id: int, parent=None):
        super().__init__(parent)
        self.project = project
        self.spec_id = spec_id

    def run(self) -> None:
        try:
            count = self.project.check_api_auth_enforcement(self.spec_id)
            self.finished_ok.emit(count)
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(str(exc))


class _GraphQLProbeWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, url: str, parent=None):
        super().__init__(parent)
        self.project = project
        self.url = url

    def run(self) -> None:
        try:
            result = probe_graphql_endpoint(self.url, self.project.scope_manager())
            self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class ApiSecurityPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None
        self._api_scan_worker: _ApiFindingsScanWorker | None = None
        self._graphql_worker: _GraphQLProbeWorker | None = None
        self._auth_enforcement_worker: _AuthEnforcementWorker | None = None

        layout = QVBoxLayout(self)
        title = QLabel("API Security")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel("Abre un proyecto para importar especificaciones y escanear su API.")
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        # --- OpenAPI/Swagger ---
        openapi_card, openapi_layout = _card("OpenAPI / Swagger")
        openapi_row = QHBoxLayout()
        import_btn = QPushButton("Importar especificacion (.json/.yaml)")
        import_btn.clicked.connect(self._import_spec)
        self.spec_combo = QComboBox()
        self.spec_combo.currentIndexChanged.connect(self._show_spec_endpoints)
        coverage_btn = QPushButton("Comparar con HTTP History")
        coverage_btn.clicked.connect(self._show_coverage)
        self.auth_enforcement_btn = QPushButton("Verificar autenticacion declarada")
        self.auth_enforcement_btn.setToolTip(
            "Busca endpoints que la especificacion marca con un esquema de "
            "seguridad pero que respondieron 2xx en el HTTP History sin "
            "ninguna cabecera Authorization/Cookie/API-key visible. No "
            "envia ninguna solicitud nueva; guarda lo que encuentra como "
            "hallazgos en Vulnerabilidades."
        )
        self.auth_enforcement_btn.clicked.connect(self._run_auth_enforcement_check)
        openapi_row.addWidget(import_btn)
        openapi_row.addWidget(self.spec_combo)
        openapi_row.addWidget(coverage_btn)
        openapi_row.addWidget(self.auth_enforcement_btn)
        openapi_row.addStretch(1)
        openapi_layout.addLayout(openapi_row)

        self.endpoints_table = QTableWidget(0, 5)
        self.endpoints_table.setHorizontalHeaderLabels(
            ["Metodo", "Ruta", "Resumen", "Parametros", "Seguridad"]
        )
        self.endpoints_table.setAlternatingRowColors(True)
        openapi_layout.addWidget(self.endpoints_table, stretch=1)

        self.coverage_summary_label = QLabel("")
        self.coverage_summary_label.setObjectName("CardCaption")
        self.coverage_summary_label.setWordWrap(True)
        openapi_layout.addWidget(self.coverage_summary_label)
        layout.addWidget(openapi_card, stretch=1)

        # --- REST: claves sensibles ---
        rest_card, rest_layout = _card("REST: exposicion de propiedades sensibles en JSON")
        rest_row = QHBoxLayout()
        self.rest_scan_btn = QPushButton("Escanear HTTP History")
        self.rest_scan_btn.clicked.connect(self._run_rest_scan)
        self.rest_status_label = QLabel("")
        self.rest_status_label.setObjectName("CardCaption")
        rest_row.addWidget(self.rest_scan_btn)
        rest_row.addWidget(self.rest_status_label)
        rest_row.addStretch(1)
        rest_layout.addLayout(rest_row)
        layout.addWidget(rest_card)

        # --- GraphQL ---
        graphql_card, graphql_layout = _card("GraphQL (deteccion + introspeccion, solo lectura)")
        graphql_row = QHBoxLayout()
        self.graphql_url_input = QLineEdit()
        self.graphql_url_input.setPlaceholderText("https://objetivo-autorizado.test/graphql")
        self.graphql_probe_btn = QPushButton("Probar endpoint GraphQL")
        self.graphql_probe_btn.clicked.connect(self._run_graphql_probe)
        graphql_row.addWidget(self.graphql_url_input, stretch=1)
        graphql_row.addWidget(self.graphql_probe_btn)
        graphql_layout.addLayout(graphql_row)

        self.graphql_status_label = QLabel("")
        self.graphql_status_label.setObjectName("CardCaption")
        graphql_layout.addWidget(self.graphql_status_label)
        self.graphql_table = make_kv_table()
        self.graphql_table.setMaximumHeight(170)
        graphql_layout.addWidget(self.graphql_table)
        layout.addWidget(graphql_card)

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self._update_enabled_state()
        self._refresh_spec_combo()

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.rest_scan_btn.setEnabled(enabled)
        self.graphql_probe_btn.setEnabled(enabled)
        self.auth_enforcement_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    # --- OpenAPI ----------------------------------------------------------
    def _import_spec(self) -> None:
        if self.project is None:
            return
        path_str, _ = QFileDialog.getOpenFileName(
            self, "Importar especificacion OpenAPI/Swagger", "", "OpenAPI (*.json *.yaml *.yml)"
        )
        if not path_str:
            return
        path = Path(path_str)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "No se pudo leer el archivo", str(exc))
            return

        fmt = "yaml" if path.suffix.lower() in (".yaml", ".yml") else "json"
        try:
            self.project.save_api_spec(name=path.name, raw_content=text, format=fmt)
        except OpenApiParseError as exc:
            QMessageBox.warning(self, "Especificacion invalida", str(exc))
            return

        self._refresh_spec_combo()
        QMessageBox.information(self, "Importado", f"Especificacion '{path.name}' importada correctamente.")

    def _refresh_spec_combo(self) -> None:
        self.spec_combo.blockSignals(True)
        self.spec_combo.clear()
        if self.project is not None:
            for spec_row in self.project.list_api_specs():
                self.spec_combo.addItem(spec_row.name, spec_row.id)
        self.spec_combo.blockSignals(False)
        self._show_spec_endpoints()

    def _current_parsed_spec(self):
        if self.project is None or self.spec_combo.currentIndex() < 0:
            return None
        spec_id = self.spec_combo.currentData()
        spec_row = next((s for s in self.project.list_api_specs() if s.id == spec_id), None)
        if spec_row is None:
            return None
        try:
            return parse_openapi(spec_row.raw_content, format_hint=spec_row.format)
        except OpenApiParseError:
            return None

    def _show_spec_endpoints(self) -> None:
        self.endpoints_table.setRowCount(0)
        self.endpoints_table.setColumnCount(5)
        self.endpoints_table.setHorizontalHeaderLabels(["Metodo", "Ruta", "Resumen", "Parametros", "Seguridad"])
        self.coverage_summary_label.setText("")
        spec = self._current_parsed_spec()
        if spec is None:
            return
        for endpoint in spec.endpoints:
            row = self.endpoints_table.rowCount()
            self.endpoints_table.insertRow(row)
            self.endpoints_table.setItem(row, 0, _method_item(endpoint.method))
            self.endpoints_table.setItem(row, 1, QTableWidgetItem(endpoint.path))
            self.endpoints_table.setItem(row, 2, QTableWidgetItem(endpoint.summary))
            params_text = ", ".join(f"{p.name}({p.location})" for p in endpoint.parameters)
            self.endpoints_table.setItem(row, 3, QTableWidgetItem(params_text))
            schemes = ", ".join(endpoint.security_schemes)
            # Un endpoint sin esquema de seguridad declarado es justo el que
            # conviene mirar primero: se marca en amarillo en vez de dejarlo vacio.
            self.endpoints_table.setItem(
                row, 4, _colored_item(schemes or "(ninguno)", None if schemes else SEVERITY_COLORS["medium"])
            )

    def _show_coverage(self) -> None:
        if self.project is None:
            return
        spec = self._current_parsed_spec()
        if spec is None:
            QMessageBox.information(self, "Sin especificacion", "Importa y selecciona una especificacion primero.")
            return

        observed = self.project.observed_method_url_pairs()
        entries = compute_coverage(spec, observed)
        summary = summarize_coverage(entries)

        self.endpoints_table.setRowCount(0)
        self.endpoints_table.setColumnCount(4)
        self.endpoints_table.setHorizontalHeaderLabels(["Metodo", "Ruta", "Documentado", "Probado"])
        for entry in entries:
            row = self.endpoints_table.rowCount()
            self.endpoints_table.insertRow(row)
            self.endpoints_table.setItem(row, 0, _method_item(entry.method))
            self.endpoints_table.setItem(row, 1, QTableWidgetItem(entry.path_template))
            self.endpoints_table.setItem(
                row, 2,
                _colored_item("Si", _OK_GREEN) if entry.documented
                else _colored_item("NO (endpoint en la sombra)", SEVERITY_COLORS["critical"]),
            )
            self.endpoints_table.setItem(
                row, 3,
                _colored_item("Si", _OK_GREEN) if entry.tested
                else _colored_item("No", SEVERITY_COLORS["medium"]),
            )

        self.coverage_summary_label.setText(
            f"Documentados y probados: {summary['documentados_probados']}  |  "
            f"Documentados sin probar: {summary['documentados_sin_probar']}  |  "
            f"Usados pero NO documentados: {summary['no_documentados_pero_usados']}  "
            "(vuelve a elegir la especificacion en la lista para ver de nuevo los endpoints)"
        )

    def _run_auth_enforcement_check(self) -> None:
        if self.project is None or self.spec_combo.currentIndex() < 0:
            QMessageBox.information(self, "Sin especificacion", "Importa y selecciona una especificacion primero.")
            return
        spec_id = self.spec_combo.currentData()
        # En un proyecto con mucho HTTP History esto recorre todas las
        # transacciones guardadas - igual que el escaneo REST de abajo,
        # corre en un QThread para no congelar la ventana mientras dura.
        self.auth_enforcement_btn.setEnabled(False)
        self._auth_enforcement_worker = _AuthEnforcementWorker(self.project, spec_id)
        self._auth_enforcement_worker.finished_ok.connect(self._on_auth_enforcement_done)
        self._auth_enforcement_worker.finished_error.connect(self._on_auth_enforcement_error)
        self._auth_enforcement_worker.start()

    def _on_auth_enforcement_done(self, count: int) -> None:
        self.auth_enforcement_btn.setEnabled(True)
        if count:
            QMessageBox.warning(
                self, "Autenticacion declarada pero no aplicada",
                f"Se encontraron {count} solicitud(es) que respondieron correctamente sin "
                "credenciales visibles, pese a que la especificacion exige autenticacion. "
                "Revisa los detalles en el panel Vulnerabilidades (motor 'api_auth').",
            )
        else:
            QMessageBox.information(
                self, "Sin hallazgos",
                "Ninguna solicitud en HTTP History respondio 2xx sin credenciales en un "
                "endpoint que la especificacion marca como protegido.",
            )

    def _on_auth_enforcement_error(self, message: str) -> None:
        self.auth_enforcement_btn.setEnabled(True)
        QMessageBox.critical(self, "Error", message)

    # --- REST ---------------------------------------------------------
    def _run_rest_scan(self) -> None:
        if self.project is None:
            return
        self.rest_scan_btn.setEnabled(False)
        self.rest_status_label.setText("Escaneando...")
        self._api_scan_worker = _ApiFindingsScanWorker(self.project)
        self._api_scan_worker.finished_ok.connect(self._on_rest_scan_done)
        self._api_scan_worker.finished_error.connect(self._on_rest_scan_error)
        self._api_scan_worker.start()

    def _on_rest_scan_done(self, total: int) -> None:
        self.rest_scan_btn.setEnabled(True)
        self.rest_status_label.setText(f"Completado: {total} hallazgo(s) guardado(s).")

    def _on_rest_scan_error(self, message: str) -> None:
        self.rest_scan_btn.setEnabled(True)
        self.rest_status_label.setText("")
        QMessageBox.warning(self, "Error en el escaneo", message)

    # --- GraphQL --------------------------------------------------------
    def _run_graphql_probe(self) -> None:
        if self.project is None:
            return
        url = self.graphql_url_input.text().strip()
        if not url:
            QMessageBox.warning(self, "URL requerida", "Ingresa la URL del endpoint GraphQL.")
            return
        self.graphql_probe_btn.setEnabled(False)
        self.graphql_status_label.setText("Probando...")
        self.graphql_table.setRowCount(0)
        self._graphql_worker = _GraphQLProbeWorker(self.project, url)
        self._graphql_worker.finished_ok.connect(self._on_graphql_probe_done)
        self._graphql_worker.finished_error.connect(self._on_graphql_probe_error)
        self._graphql_worker.start()

    def _on_graphql_probe_done(self, result: GraphQLProbeResult) -> None:
        self.graphql_probe_btn.setEnabled(True)
        if result.error:
            self.graphql_status_label.setText(f"Error: {result.error}")
            set_kv_rows(self.graphql_table, [("Es GraphQL", str(result.is_graphql), None)])
            return

        rows: list[tuple[str, str, str | None]] = [
            ("Es GraphQL", "Si" if result.is_graphql else "No", _OK_GREEN if result.is_graphql else None),
        ]
        status = "Sonda completa."
        if result.is_graphql:
            rows.append((
                "Introspeccion habilitada",
                "Si (expone el esquema completo)" if result.introspection_enabled else "No",
                SEVERITY_COLORS["medium"] if result.introspection_enabled else _OK_GREEN,
            ))
            if result.introspection_enabled:
                rows.append(("Tipos encontrados", str(result.type_count), None))
                rows.append(("Tipo de consulta raiz", result.query_type_name or "-", None))
                rows.append(("Tipo de mutacion raiz", result.mutation_type_name or "-", None))
                rows.append((
                    "Limite de profundidad de queries",
                    "Sin limite (posible DoS)" if result.unbounded_query_depth else "Si tiene limite",
                    SEVERITY_COLORS["medium"] if result.unbounded_query_depth else _OK_GREEN,
                ))
            rows.append((
                "Batching de operaciones",
                "Si (posible bypass de rate limiting)" if result.batching_enabled else "No",
                SEVERITY_COLORS["medium"] if result.batching_enabled else _OK_GREEN,
            ))
            findings = build_graphql_findings(result)
            if findings and self.project is not None:
                for finding in findings:
                    self.project.record_standalone_finding(finding)
                status = f"Sonda completa. Se guardaron {len(findings)} hallazgo(s) en Vulnerabilidades."
        set_kv_rows(self.graphql_table, rows)
        self.graphql_status_label.setText(status)

    def _on_graphql_probe_error(self, message: str) -> None:
        self.graphql_probe_btn.setEnabled(True)
        self.graphql_status_label.setText(f"Error: {message}")
        self.graphql_table.setRowCount(0)
