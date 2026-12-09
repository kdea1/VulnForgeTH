"""Panel Intruder: configurar posiciones de ataque, asignarles listas de
valores, y ejecutar sniper/pitchfork/cluster_bomb sobre una solicitud
base, con resultados en vivo.

El motor (IntruderEngine) corre en su propio hilo con un
ThreadPoolExecutor interno; el puente `_IntruderBridge` (mismo patron
que `_ProxyBridge`/`_CrawlerBridge`) es el unico punto de contacto entre
esos hilos y los widgets de Qt.
"""
from __future__ import annotations

from collections import Counter

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDoubleSpinBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtCore import Qt

from vulnforge.core.intruder.attack_generator import ATTACK_MODES, IntruderPosition, estimate_total_requests
from vulnforge.core.intruder.engine import IntruderConfig, IntruderEngine, IntruderResult
from vulnforge.core.intruder.payload_sets import get_builtin_payload_set, list_builtin_payload_sets
from vulnforge.core.project_manager import OpenProject
from vulnforge.core.scanner.active.injection_points import extract_injection_points
from vulnforge.ui.theme import SEVERITY_COLORS
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.http_editor import HttpRequestEditor
from vulnforge.ui.widgets.status_colors import status_color as _status_color
from vulnforge.ui.widgets.status_colors import status_pill_style as _status_pill_style


def _parse_payload_lines(text: str) -> list[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    return lines


class _IntruderBridge(QObject):
    result_ready = Signal(object)
    finished = Signal(int, int)


class IntruderPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None
        self.engine: IntruderEngine | None = None
        self._detected_points: list = []
        self._payloads_by_point: dict[str, list[str]] = {}
        self._selected_point_name: str | None = None

        self._bridge = _IntruderBridge()
        self._bridge.result_ready.connect(self._on_result)
        self._bridge.finished.connect(self._on_finished)

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        # 4 tarjetas apiladas (solicitud base, posiciones+payloads,
        # configuracion, resultados); sin scroll se comprimen todas para
        # entrar en la ventana, igual que le paso al Proxy antes - con
        # scroll cada una se queda con su tamano natural.
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        scroll_area.setWidget(scroll_content)
        outer_layout.addWidget(scroll_area)

        title = QLabel("Intruder")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel(
            "Abre un proyecto con reglas de alcance ALLOW antes de atacar."
        )
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        # --- Solicitud base ---
        request_card, request_layout = _card("Solicitud base")
        self.request_editor = HttpRequestEditor()
        request_layout.addWidget(self.request_editor)

        detect_row = QHBoxLayout()
        detect_btn = QPushButton("Detectar posiciones")
        detect_btn.clicked.connect(self._detect_positions)
        detect_row.addWidget(detect_btn)
        detect_row.addStretch(1)
        request_layout.addLayout(detect_row)
        layout.addWidget(request_card)

        # --- Posiciones + editor de payloads ---
        positions_card, positions_layout = _card("Posiciones de ataque")
        positions_split = QSplitter()
        self.positions_table = QTableWidget(0, 4)
        self.positions_table.setHorizontalHeaderLabels(["Atacar", "Nombre", "Ubicacion", "Valor base"])
        self.positions_table.itemSelectionChanged.connect(self._load_selected_position_payloads)
        positions_split.addWidget(self.positions_table)

        payload_container = QWidget()
        payload_layout = QVBoxLayout(payload_container)
        payload_layout.addWidget(QLabel("Payloads de la posicion seleccionada (uno por linea):"))
        self.payload_editor = QPlainTextEdit()
        self.payload_editor.textChanged.connect(self._save_current_payloads)
        payload_layout.addWidget(self.payload_editor)
        builtin_row = QHBoxLayout()
        self.builtin_combo = QComboBox()
        self.builtin_combo.addItems(list_builtin_payload_sets())
        load_builtin_btn = QPushButton("Cargar diccionario integrado")
        load_builtin_btn.clicked.connect(self._load_builtin_payload_set)
        builtin_row.addWidget(self.builtin_combo)
        builtin_row.addWidget(load_builtin_btn)
        builtin_row.addStretch(1)
        payload_layout.addLayout(builtin_row)
        positions_split.addWidget(payload_container)
        positions_layout.addWidget(positions_split)
        layout.addWidget(positions_card)

        # --- Configuracion del ataque ---
        config_card, config_layout = _card("Configuracion del ataque")
        config_row = QHBoxLayout()
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(ATTACK_MODES)
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(1, 50)
        self.concurrency_spin.setValue(5)
        self.max_requests_spin = QSpinBox()
        self.max_requests_spin.setRange(1, 10000)
        self.max_requests_spin.setValue(500)
        self.rate_spin = QDoubleSpinBox()
        self.rate_spin.setRange(0, 1000)
        self.rate_spin.setValue(0)
        self.rate_spin.setSuffix(" req/s (0 = sin limite)")
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1, 120)
        self.timeout_spin.setValue(15)

        config_row.addWidget(QLabel("Modo:"))
        config_row.addWidget(self.mode_combo)
        config_row.addWidget(QLabel("Concurrencia:"))
        config_row.addWidget(self.concurrency_spin)
        config_row.addWidget(QLabel("Max solicitudes:"))
        config_row.addWidget(self.max_requests_spin)
        config_row.addWidget(self.rate_spin)
        config_row.addWidget(QLabel("Timeout (s):"))
        config_row.addWidget(self.timeout_spin)
        config_layout.addLayout(config_row)

        grep_row = QHBoxLayout()
        grep_label = QLabel("Grep Match:")
        grep_label.setToolTip(
            "Terminos a buscar en el cuerpo COMPLETO de cada respuesta (separados por ';'). "
            "Util cuando el codigo/tamano/tiempo no alcanzan para distinguir el resultado "
            "interesante, como un login por fuerza bruta donde la unica diferencia es una "
            "palabra en el cuerpo ('Bienvenido' vs 'Credenciales invalidas')."
        )
        self.grep_match_input = QLineEdit()
        self.grep_match_input.setPlaceholderText("Bienvenido;Welcome;dashboard (opcional, separados por ';')")
        grep_row.addWidget(grep_label)
        grep_row.addWidget(self.grep_match_input)
        config_layout.addLayout(grep_row)

        action_row = QHBoxLayout()
        self.start_btn = QPushButton("Iniciar ataque")
        self.start_btn.clicked.connect(self._toggle_attack)
        self.status_label = QLabel("Detenido")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))
        action_row.addWidget(self.start_btn)
        action_row.addWidget(self.status_label)
        action_row.addStretch(1)
        config_layout.addLayout(action_row)
        layout.addWidget(config_card)

        # --- Resultados ---
        results_card, results_layout = _card(
            "Resultados (la columna Longitud resalta las respuestas de tamano distinto al resto - ahi suele estar lo interesante)"
        )
        results_split = QSplitter()
        self.results_table = QTableWidget(0, 7)
        self.results_table.setHorizontalHeaderLabels(
            ["#", "Valores", "Estado", "Longitud", "Tiempo (ms)", "Coincide", "Error"]
        )
        self.results_table.setSortingEnabled(True)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.itemSelectionChanged.connect(self._show_selected_response)
        results_split.addWidget(self.results_table)

        self.response_preview = QPlainTextEdit()
        self.response_preview.setReadOnly(True)
        results_split.addWidget(self.response_preview)
        results_layout.addWidget(results_split, stretch=1)
        layout.addWidget(results_card, stretch=1)

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        if self.engine is not None and self.engine.is_running:
            self._stop_attack()
        self.project = project
        self._update_enabled_state()

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.start_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    # --- Deteccion de posiciones ----------------------------------------
    def _detect_positions(self) -> None:
        method = self.request_editor.method_combo.currentText()
        url = self.request_editor.url_input.text().strip()
        headers = self.request_editor.headers_dict()
        body = self.request_editor.body_edit.toPlainText()
        if not url:
            QMessageBox.warning(self, "URL requerida", "Ingresa una URL de destino.")
            return

        self._detected_points = extract_injection_points(method, url, headers, body)
        self._payloads_by_point = {p.name: [] for p in self._detected_points}
        self.positions_table.setRowCount(0)
        for point in self._detected_points:
            row = self.positions_table.rowCount()
            self.positions_table.insertRow(row)
            check_item = QTableWidgetItem()
            check_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            check_item.setCheckState(Qt.CheckState.Unchecked)
            self.positions_table.setItem(row, 0, check_item)
            self.positions_table.setItem(row, 1, QTableWidgetItem(point.name))
            self.positions_table.setItem(row, 2, QTableWidgetItem(point.location))
            self.positions_table.setItem(row, 3, QTableWidgetItem(point.original_value))

        if not self._detected_points:
            QMessageBox.information(
                self, "Sin posiciones",
                "No se detectaron parametros de query, formulario o JSON en esta solicitud.",
            )

    def _load_selected_position_payloads(self) -> None:
        row = self.positions_table.currentRow()
        if row < 0 or row >= len(self._detected_points):
            self._selected_point_name = None
            return
        point_name = self.positions_table.item(row, 1).text()
        self._selected_point_name = point_name
        payloads = self._payloads_by_point.get(point_name, [])
        self.payload_editor.blockSignals(True)
        self.payload_editor.setPlainText("\n".join(payloads))
        self.payload_editor.blockSignals(False)

    def _save_current_payloads(self) -> None:
        if self._selected_point_name is None:
            return
        self._payloads_by_point[self._selected_point_name] = _parse_payload_lines(
            self.payload_editor.toPlainText()
        )

    def _load_builtin_payload_set(self) -> None:
        if self._selected_point_name is None:
            QMessageBox.information(self, "Selecciona una posicion", "Elige una fila en la tabla primero.")
            return
        payloads = get_builtin_payload_set(self.builtin_combo.currentText())
        self.payload_editor.setPlainText("\n".join(payloads))

    def _collect_attack_positions(self) -> list[IntruderPosition]:
        positions = []
        for row, point in enumerate(self._detected_points):
            check_item = self.positions_table.item(row, 0)
            if check_item is None or check_item.checkState() != Qt.CheckState.Checked:
                continue
            payloads = self._payloads_by_point.get(point.name, [])
            if payloads:
                positions.append(IntruderPosition(injection_point=point, payloads=payloads))
        return positions

    # --- Ataque ----------------------------------------------------------
    def _toggle_attack(self) -> None:
        if self.engine is not None and self.engine.is_running:
            self._stop_attack()
        else:
            self._start_attack()

    def _start_attack(self) -> None:
        if self.project is None:
            return
        positions = self._collect_attack_positions()
        if not positions:
            QMessageBox.warning(
                self, "Sin posiciones configuradas",
                "Marca al menos una posicion y asignale una lista de payloads.",
            )
            return

        mode = self.mode_combo.currentText()
        estimated = estimate_total_requests(positions, mode)
        max_requests = self.max_requests_spin.value()
        if estimated > max_requests:
            confirm = QMessageBox.question(
                self, "Confirmar",
                f"Este ataque generaria {estimated} combinaciones, pero el limite "
                f"configurado es {max_requests}. Se enviaran solo las primeras "
                f"{max_requests}. ¿Continuar?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return

        grep_terms = tuple(
            term.strip() for term in self.grep_match_input.text().split(";") if term.strip()
        )
        config = IntruderConfig(
            attack_mode=mode,
            concurrency=self.concurrency_spin.value(),
            timeout_seconds=self.timeout_spin.value(),
            max_total_requests=max_requests,
            requests_per_second=self.rate_spin.value() or None,
            grep_match_terms=grep_terms,
        )

        self.results_table.setRowCount(0)
        self.engine = IntruderEngine(self.project.scope_manager(), config)
        self.engine.start(
            method=self.request_editor.method_combo.currentText(),
            url=self.request_editor.url_input.text().strip(),
            headers=self.request_editor.headers_dict(),
            body=self.request_editor.body_edit.toPlainText(),
            positions=positions,
            on_result=self._bridge.result_ready.emit,
            on_finished=self._bridge.finished.emit,
        )
        self.start_btn.setText("Detener ataque")
        self.status_label.setText(f"Atacando (estimado: {min(estimated, max_requests)} solicitudes)...")
        self.status_label.setStyleSheet(_status_pill_style("#4caf50"))

    def _stop_attack(self) -> None:
        if self.engine is not None:
            self.engine.stop()
        self.start_btn.setText("Iniciar ataque")
        self.status_label.setText("Detenido")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))

    def _on_result(self, result: IntruderResult) -> None:
        # setSortingEnabled(True) reordena filas al hacer clic en un
        # encabezado, por lo que el resultado se guarda en el propio item
        # (Qt.ItemDataRole.UserRole) y no en un diccionario indexado por
        # fila, que quedaria desincronizado tras ordenar.
        self.results_table.setSortingEnabled(False)
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        index_item = QTableWidgetItem(str(result.index))
        index_item.setData(Qt.ItemDataRole.UserRole, result)
        self.results_table.setItem(row, 0, index_item)
        values_text = " | ".join(f"{k}={v}" for k, v in result.values.items())
        self.results_table.setItem(row, 1, QTableWidgetItem(values_text))
        status_text = str(result.status_code) if result.status_code else "-"
        status_item = QTableWidgetItem(status_text)
        color = _status_color(result.status_code, result.error)
        if color:
            status_item.setForeground(QColor(color))
        self.results_table.setItem(row, 2, status_item)
        self.results_table.setItem(row, 3, QTableWidgetItem(str(result.response_length)))
        self.results_table.setItem(row, 4, QTableWidgetItem(f"{result.duration_ms:.0f}"))
        grep_item = QTableWidgetItem("Si" if result.grep_matched else "")
        if result.grep_matched:
            grep_item.setForeground(QColor(SEVERITY_COLORS["critical"]))
            font = grep_item.font()
            font.setBold(True)
            grep_item.setFont(font)
        self.results_table.setItem(row, 5, grep_item)
        self.results_table.setItem(row, 6, QTableWidgetItem(result.error))
        self.results_table.setSortingEnabled(True)

    def _on_finished(self, sent: int, estimated: int) -> None:
        self.start_btn.setText("Iniciar ataque")
        self.status_label.setText(f"Completado: {sent} solicitud(es) enviada(s) de {estimated} estimada(s).")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["informational"]))
        self._highlight_length_anomalies()

    def _highlight_length_anomalies(self) -> None:
        """Resalta en amarillo las filas cuya longitud de respuesta NO es
        la mas comun del ataque - el truco clasico para encontrar la
        respuesta "interesante" entre cientos sin leerlas una por una.
        """
        lengths = []
        for row in range(self.results_table.rowCount()):
            item = self.results_table.item(row, 3)
            if item is not None and item.text().isdigit():
                lengths.append(int(item.text()))
        if len(set(lengths)) <= 1:
            return  # todas iguales (o no hay datos): no hay nada que resaltar
        most_common_length, _ = Counter(lengths).most_common(1)[0]
        for row in range(self.results_table.rowCount()):
            item = self.results_table.item(row, 3)
            if item is not None and item.text().isdigit() and int(item.text()) != most_common_length:
                item.setForeground(QColor(SEVERITY_COLORS["medium"]))
                font = item.font()
                font.setBold(True)
                item.setFont(font)

    def _show_selected_response(self) -> None:
        row = self.results_table.currentRow()
        if row < 0:
            return
        item = self.results_table.item(row, 0)
        result = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if result is None:
            return
        if result.error:
            self.response_preview.setPlainText(f"Error: {result.error}")
        else:
            self.response_preview.setPlainText(result.response_body_preview)
