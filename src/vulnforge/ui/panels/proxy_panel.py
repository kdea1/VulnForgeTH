"""Panel Proxy: interceptacion HTTP/HTTPS con CA local.

Arranca/detiene core.proxy.http_proxy_server.ProxyServer, muestra las
solicitudes pausadas (para editar/forward/drop) y el historial reciente
capturado por el proxy. El servidor corre en hilos propios; este panel
solo lo controla y hace polling periodico (QTimer) para reflejar su
estado, ya que las transacciones se escriben desde esos hilos y no desde
el hilo de Qt.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.models import InterceptRuleAction, MatchReplaceStage, MatchReplaceTarget
from vulnforge.core.project_manager import OpenProject
from vulnforge.core.proxy.certificate_authority import CertificateAuthority, INSTALL_INSTRUCTIONS
from vulnforge.core.proxy.http_proxy_server import ProxyServer, TransactionRecord, WebSocketMessageRecord
from vulnforge.core.proxy.interception import (
    InterceptionController,
    PendingExchange,
    WebSocketInterceptionController,
)
from vulnforge.core.proxy.match_replace import MatchReplaceEngine
from vulnforge.ui.theme import SEVERITY_COLORS
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.http_editor import HttpRequestEditor
from vulnforge.ui.widgets.status_colors import status_color as _status_color
from vulnforge.ui.widgets.status_colors import status_pill_style as _status_pill_style


class _ProxyBridge(QObject):
    """Puente entre los hilos del proxy (workers en threading) y la UI de
    Qt. El servidor proxy llama a `emit_transaction` desde un hilo que no
    es el de la UI; emitir una Signal de Qt desde otro hilo es seguro y
    Qt encola automaticamente la ejecucion del slot en el hilo del
    receptor (aqui, el hilo principal donde vive ProxyPanel).
    """

    transaction_received = Signal(object)
    websocket_message_received = Signal(object)

    def emit_transaction(self, record: TransactionRecord) -> None:
        self.transaction_received.emit(record)

    def emit_websocket_message(self, record: WebSocketMessageRecord) -> None:
        self.websocket_message_received.emit(record)


class ProxyPanel(QWidget):
    def __init__(self, on_transaction_saved):
        super().__init__()
        self.project: OpenProject | None = None
        self.on_transaction_saved = on_transaction_saved
        self.certificate_authority = CertificateAuthority()
        self.interception = InterceptionController()
        self.match_replace = MatchReplaceEngine()
        self.ws_interception = WebSocketInterceptionController()
        self.proxy_server: ProxyServer | None = None
        self._selected_exchange_id: int | None = None
        self._selected_exchange_stage: str | None = None
        self._selected_ws_frame_id: int | None = None
        self._bridge = _ProxyBridge()
        self._bridge.transaction_received.connect(self._on_proxy_transaction)
        self._bridge.websocket_message_received.connect(self._on_websocket_message)

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        # Hay muchas tarjetas en este panel (control, reglas, Match &
        # Replace, pausados+editor, historial, WebSocket x2); sin scroll
        # todas se comprimen para entrar en la ventana y el editor de la
        # solicitud pausada -el que mas espacio util necesita- queda
        # reducido a una tira inservible. Con scroll, cada tarjeta se
        # queda con su tamano natural y el usuario baja para ver el resto.
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        scroll_area.setWidget(scroll_content)
        outer_layout.addWidget(scroll_area)

        title = QLabel("Proxy HTTP/HTTPS")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel(
            "Abre un proyecto con reglas de alcance ALLOW antes de iniciar el proxy."
        )
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        # --- Controles de arranque ---
        control_card, control_layout = _card("Control del proxy")
        control_row = QHBoxLayout()
        self.host_input = QLineEdit("127.0.0.1")
        self.host_input.setFixedWidth(120)
        self.port_input = QSpinBox()
        self.port_input.setRange(1024, 65535)
        self.port_input.setValue(8080)
        self.start_btn = QPushButton("Iniciar proxy")
        self.start_btn.clicked.connect(self._toggle_proxy)
        self.status_label = QLabel("Detenido")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))
        export_ca_btn = QPushButton("Exportar certificado CA")
        export_ca_btn.clicked.connect(self._export_ca)

        control_row.addWidget(QLabel("Host:"))
        control_row.addWidget(self.host_input)
        control_row.addWidget(QLabel("Puerto:"))
        control_row.addWidget(self.port_input)
        control_row.addWidget(self.start_btn)
        control_row.addWidget(self.status_label)
        control_row.addStretch(1)
        control_row.addWidget(export_ca_btn)
        control_layout.addLayout(control_row)

        intercept_row = QHBoxLayout()
        self.intercept_checkbox = QCheckBox("Interceptar solicitudes (todo lo que no este excluido por una regla)")
        self.intercept_checkbox.toggled.connect(self.interception.set_master_enabled)
        self.intercept_response_checkbox = QCheckBox("Interceptar tambien las respuestas")
        self.intercept_response_checkbox.toggled.connect(self.interception.set_master_enabled_response)
        intercept_row.addWidget(self.intercept_checkbox)
        intercept_row.addWidget(self.intercept_response_checkbox)
        intercept_row.addStretch(1)
        control_layout.addLayout(intercept_row)
        layout.addWidget(control_card)

        # --- Reglas de interceptacion ---
        rules_card, rules_layout = _card("Reglas de interceptacion (IGNORE excluye ruido, ej. estaticos)")
        rules_row = QHBoxLayout()
        self.rule_action_combo = QComboBox()
        self.rule_action_combo.addItems([a.value for a in InterceptRuleAction])
        self.rule_host_input = QLineEdit()
        self.rule_host_input.setPlaceholderText("patron de host, ej: *.objetivo.test o *.css")
        self.rule_path_input = QLineEdit()
        self.rule_path_input.setPlaceholderText("prefijo de ruta (opcional)")
        self.rule_method_input = QLineEdit("*")
        self.rule_method_input.setFixedWidth(60)
        add_rule_btn = QPushButton("Agregar regla")
        add_rule_btn.clicked.connect(self._add_rule)
        rules_row.addWidget(self.rule_action_combo)
        rules_row.addWidget(self.rule_host_input)
        rules_row.addWidget(self.rule_path_input)
        rules_row.addWidget(self.rule_method_input)
        rules_row.addWidget(add_rule_btn)
        rules_layout.addLayout(rules_row)

        self.rules_table = QTableWidget(0, 4)
        self.rules_table.setHorizontalHeaderLabels(["Accion", "Host", "Ruta", "Metodo"])
        self.rules_table.setMaximumHeight(120)
        self.rules_table.setAlternatingRowColors(True)
        rules_layout.addWidget(self.rules_table)
        layout.addWidget(rules_card)

        # --- Reglas de Match & Replace ---
        mr_card, mr_layout = _card(
            "Match & Replace (modifica cada request/response automaticamente, sin pausar)"
        )
        mr_row = QHBoxLayout()
        self.mr_stage_combo = QComboBox()
        self.mr_stage_combo.addItems([s.value for s in MatchReplaceStage])
        self.mr_target_combo = QComboBox()
        self.mr_target_combo.addItems([t.value for t in MatchReplaceTarget])
        self.mr_host_input = QLineEdit("*")
        self.mr_host_input.setPlaceholderText("patron de host, ej: *.objetivo.test")
        self.mr_match_input = QLineEdit()
        self.mr_match_input.setPlaceholderText("regex a buscar, ej: Authorization: .*")
        self.mr_replace_input = QLineEdit()
        self.mr_replace_input.setPlaceholderText("reemplazo, ej: Authorization: Bearer XYZ")
        add_mr_btn = QPushButton("Agregar regla")
        add_mr_btn.clicked.connect(self._add_match_replace_rule)
        mr_row.addWidget(self.mr_stage_combo)
        mr_row.addWidget(self.mr_target_combo)
        mr_row.addWidget(self.mr_host_input)
        mr_row.addWidget(self.mr_match_input)
        mr_row.addWidget(self.mr_replace_input)
        mr_row.addWidget(add_mr_btn)
        mr_layout.addLayout(mr_row)

        self.mr_table = QTableWidget(0, 5)
        self.mr_table.setHorizontalHeaderLabels(["Etapa", "Objetivo", "Host", "Buscar", "Reemplazar"])
        self.mr_table.setMaximumHeight(120)
        self.mr_table.setAlternatingRowColors(True)
        mr_layout.addWidget(self.mr_table)
        layout.addWidget(mr_card)

        # --- Solicitudes pausadas + editor ---
        pending_card, pending_layout = _card("Solicitudes interceptadas (pausadas)")

        splitter = QSplitter()
        splitter.setMinimumHeight(420)  # para que el editor de abajo sea usable, no una tira
        self.pending_table = QTableWidget(0, 4)
        self.pending_table.setHorizontalHeaderLabels(["ID", "Etapa", "Metodo", "URL"])
        self.pending_table.setAlternatingRowColors(True)
        self.pending_table.itemSelectionChanged.connect(self._load_selected_exchange)
        splitter.addWidget(self.pending_table)

        editor_container = QWidget()
        editor_layout = QVBoxLayout(editor_container)
        status_row = QHBoxLayout()
        self.response_status_label = QLabel("Codigo de estado HTTP (solo si es una respuesta pausada):")
        self.response_status_input = QLineEdit()
        self.response_status_input.setFixedWidth(60)
        status_row.addWidget(self.response_status_label)
        status_row.addWidget(self.response_status_input)
        status_row.addStretch(1)
        editor_layout.addLayout(status_row)
        self.exchange_editor = HttpRequestEditor()
        editor_layout.addWidget(self.exchange_editor)
        decision_row = QHBoxLayout()
        self.forward_btn = QPushButton("Forward")
        self.forward_btn.clicked.connect(lambda: self._resolve_selected("forward"))
        self.drop_btn = QPushButton("Drop")
        self.drop_btn.setObjectName("DangerButton")
        self.drop_btn.clicked.connect(lambda: self._resolve_selected("drop"))
        decision_row.addWidget(self.forward_btn)
        decision_row.addWidget(self.drop_btn)
        decision_row.addStretch(1)
        editor_layout.addLayout(decision_row)
        splitter.addWidget(editor_container)
        pending_layout.addWidget(splitter)
        layout.addWidget(pending_card)

        # --- Historial reciente del proxy ---
        recent_card, recent_layout = _card("Trafico reciente capturado por el proxy")
        self.recent_table = QTableWidget(0, 4)
        self.recent_table.setHorizontalHeaderLabels(["Metodo", "URL", "Estado", "Tiempo (ms)"])
        self.recent_table.setAlternatingRowColors(True)
        recent_layout.addWidget(self.recent_table)
        layout.addWidget(recent_card)

        # --- Interceptacion de WebSocket (pausar/editar un frame de datos) ---
        ws_intercept_card, ws_intercept_layout = _card(
            "Interceptar WebSocket (pausar y editar un mensaje de texto/binario antes de relayarlo)"
        )
        self.ws_intercept_checkbox = QCheckBox("Interceptar frames de datos de WebSocket (ambas direcciones)")
        self.ws_intercept_checkbox.toggled.connect(self.ws_interception.set_master_enabled)
        ws_intercept_layout.addWidget(self.ws_intercept_checkbox)

        self.ws_pending_table = QTableWidget(0, 4)
        self.ws_pending_table.setHorizontalHeaderLabels(["ID", "Conexion", "Direccion", "Tipo"])
        self.ws_pending_table.setMaximumHeight(120)
        self.ws_pending_table.setAlternatingRowColors(True)
        self.ws_pending_table.itemSelectionChanged.connect(self._load_selected_ws_frame)
        ws_intercept_layout.addWidget(self.ws_pending_table)

        self.ws_frame_editor = QTextEdit()
        self.ws_frame_editor.setMaximumHeight(100)
        ws_intercept_layout.addWidget(self.ws_frame_editor)

        ws_decision_row = QHBoxLayout()
        self.ws_forward_btn = QPushButton("Forward")
        self.ws_forward_btn.clicked.connect(lambda: self._resolve_selected_ws_frame("forward"))
        self.ws_drop_btn = QPushButton("Drop")
        self.ws_drop_btn.setObjectName("DangerButton")
        self.ws_drop_btn.clicked.connect(lambda: self._resolve_selected_ws_frame("drop"))
        ws_decision_row.addWidget(self.ws_forward_btn)
        ws_decision_row.addWidget(self.ws_drop_btn)
        ws_decision_row.addStretch(1)
        ws_intercept_layout.addLayout(ws_decision_row)
        layout.addWidget(ws_intercept_card)

        # --- Historial WebSocket ---
        ws_card, ws_layout = _card("Historial WebSocket (todo lo relayado, ya editado si corresponde)")
        self.ws_table = QTableWidget(0, 5)
        self.ws_table.setHorizontalHeaderLabels(["Conexion", "Direccion", "Tipo", "Contenido", "Bytes"])
        self.ws_table.setAlternatingRowColors(True)
        ws_layout.addWidget(self.ws_table)
        layout.addWidget(ws_card)

        self._timer = QTimer(self)
        self._timer.setInterval(700)
        self._timer.timeout.connect(self._poll)
        self._timer.start()

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        if self.proxy_server is not None and self.proxy_server.is_running:
            self._stop_proxy()
        self.project = project
        self._refresh_rules_table()
        self._refresh_match_replace_table()
        self._update_enabled_state()

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.start_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    # --- Proxy start/stop -------------------------------------------------
    def _toggle_proxy(self) -> None:
        if self.proxy_server is not None and self.proxy_server.is_running:
            self._stop_proxy()
        else:
            self._start_proxy()

    def _start_proxy(self) -> None:
        if self.project is None:
            return
        self.interception.set_rules(self.project.list_intercept_rules())
        self.match_replace.set_rules(self.project.list_match_replace_rules())
        scope_manager = self.project.scope_manager()
        self.proxy_server = ProxyServer(
            scope_manager=scope_manager,
            interception=self.interception,
            certificate_authority=self.certificate_authority,
            on_transaction=self._bridge.emit_transaction,
            host=self.host_input.text().strip() or "127.0.0.1",
            port=self.port_input.value(),
            on_websocket_message=self._bridge.emit_websocket_message,
            match_replace=self.match_replace,
            ws_interception=self.ws_interception,
        )
        try:
            self.proxy_server.start()
        except OSError as exc:
            QMessageBox.critical(self, "No se pudo iniciar el proxy", str(exc))
            self.proxy_server = None
            return
        self.start_btn.setText("Detener proxy")
        self.status_label.setText(f"Escuchando en {self.host_input.text()}:{self.port_input.value()}")
        self.status_label.setStyleSheet(_status_pill_style("#4caf50"))

    def _stop_proxy(self) -> None:
        if self.proxy_server is not None:
            self.proxy_server.stop()
        self.start_btn.setText("Iniciar proxy")
        self.status_label.setText("Detenido")
        self.status_label.setStyleSheet(_status_pill_style(SEVERITY_COLORS["critical"]))

    # --- Reglas -------------------------------------------------------
    def _add_rule(self) -> None:
        if self.project is None:
            return
        host = self.rule_host_input.text().strip() or "*"
        action = InterceptRuleAction(self.rule_action_combo.currentText())
        self.project.add_intercept_rule(
            host_pattern=host,
            action=action,
            path_prefix=self.rule_path_input.text().strip(),
            method=self.rule_method_input.text().strip() or "*",
        )
        self.rule_host_input.clear()
        self.rule_path_input.clear()
        self.rule_method_input.setText("*")
        self._refresh_rules_table()
        self.interception.set_rules(self.project.list_intercept_rules())

    def _refresh_rules_table(self) -> None:
        self.rules_table.setRowCount(0)
        if self.project is None:
            return
        for rule in self.project.list_intercept_rules():
            row = self.rules_table.rowCount()
            self.rules_table.insertRow(row)
            self.rules_table.setItem(row, 0, QTableWidgetItem(rule.action.value))
            self.rules_table.setItem(row, 1, QTableWidgetItem(rule.host_pattern))
            self.rules_table.setItem(row, 2, QTableWidgetItem(rule.path_prefix))
            self.rules_table.setItem(row, 3, QTableWidgetItem(rule.method))

    # --- Match & Replace ----------------------------------------------
    def _add_match_replace_rule(self) -> None:
        if self.project is None:
            return
        self.project.add_match_replace_rule(
            stage=MatchReplaceStage(self.mr_stage_combo.currentText()),
            target=MatchReplaceTarget(self.mr_target_combo.currentText()),
            match_pattern=self.mr_match_input.text(),
            replace_with=self.mr_replace_input.text(),
            host_pattern=self.mr_host_input.text().strip() or "*",
        )
        self.mr_match_input.clear()
        self.mr_replace_input.clear()
        self._refresh_match_replace_table()
        self.match_replace.set_rules(self.project.list_match_replace_rules())

    def _refresh_match_replace_table(self) -> None:
        self.mr_table.setRowCount(0)
        if self.project is None:
            return
        for rule in self.project.list_match_replace_rules():
            row = self.mr_table.rowCount()
            self.mr_table.insertRow(row)
            self.mr_table.setItem(row, 0, QTableWidgetItem(rule.stage.value))
            self.mr_table.setItem(row, 1, QTableWidgetItem(rule.target.value))
            self.mr_table.setItem(row, 2, QTableWidgetItem(rule.host_pattern))
            self.mr_table.setItem(row, 3, QTableWidgetItem(rule.match_pattern))
            self.mr_table.setItem(row, 4, QTableWidgetItem(rule.replace_with))

    # --- CA -------------------------------------------------------------
    def _export_ca(self) -> None:
        path_str, _ = QFileDialog.getSaveFileName(
            self, "Exportar certificado CA", "vulnforge_ca_cert.pem", "Certificado (*.pem *.crt)"
        )
        if not path_str:
            return
        self.certificate_authority.export_ca_certificate(Path(path_str))
        QMessageBox.information(self, "Certificado exportado", INSTALL_INSTRUCTIONS)

    # --- Polling: solicitudes pausadas + historial reciente -----------
    def _poll(self) -> None:
        self._refresh_pending_table()
        self._refresh_ws_pending_table()

    def _refresh_pending_table(self) -> None:
        pending = self.interception.list_pending()
        self.pending_table.setRowCount(0)
        for exchange in pending:
            row = self.pending_table.rowCount()
            self.pending_table.insertRow(row)
            self.pending_table.setItem(row, 0, QTableWidgetItem(str(exchange.id)))
            stage_label = "Respuesta" if exchange.stage == "response" else "Solicitud"
            self.pending_table.setItem(row, 1, QTableWidgetItem(stage_label))
            method_or_status = (
                str(exchange.status_code) if exchange.stage == "response" else exchange.method
            )
            self.pending_table.setItem(row, 2, QTableWidgetItem(method_or_status))
            self.pending_table.setItem(row, 3, QTableWidgetItem(exchange.url))

    def _load_selected_exchange(self) -> None:
        row = self.pending_table.currentRow()
        if row < 0:
            self._selected_exchange_id = None
            self._selected_exchange_stage = None
            return
        exchange_id = int(self.pending_table.item(row, 0).text())
        self._selected_exchange_id = exchange_id
        exchange = next((e for e in self.interception.list_pending() if e.id == exchange_id), None)
        if exchange is None:
            return
        self._selected_exchange_stage = exchange.stage
        self.exchange_editor.method_combo.setCurrentText(exchange.method)
        self.exchange_editor.url_input.setText(exchange.url)
        self.exchange_editor.set_headers_dict(exchange.headers)
        self.exchange_editor.body_edit.setPlainText(exchange.body.decode("utf-8", errors="replace"))
        is_response = exchange.stage == "response"
        self.response_status_input.setEnabled(is_response)
        self.response_status_input.setText(str(exchange.status_code) if is_response else "")
        self.exchange_editor.method_combo.setEnabled(not is_response)
        self.exchange_editor.url_input.setEnabled(not is_response)

    def _resolve_selected(self, action: str) -> None:
        if self._selected_exchange_id is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona una solicitud o respuesta pausada.")
            return
        is_response = self._selected_exchange_stage == "response"
        edited_headers = self.exchange_editor.headers_dict() if action == "forward" else None
        edited_body = (
            self.exchange_editor.body_edit.toPlainText().encode("utf-8") if action == "forward" else None
        )
        edited_method = self.exchange_editor.method_combo.currentText() if action == "forward" and not is_response else None
        edited_url = self.exchange_editor.url_input.text() if action == "forward" and not is_response else None
        edited_status_code = None
        if action == "forward" and is_response:
            try:
                edited_status_code = int(self.response_status_input.text().strip())
            except ValueError:
                edited_status_code = None  # se queda con el codigo original si el campo no es un numero valido
        self.interception.resolve(
            self._selected_exchange_id,
            action,
            edited_method=edited_method,
            edited_url=edited_url,
            edited_headers=edited_headers,
            edited_body=edited_body,
            edited_status_code=edited_status_code,
        )
        self._selected_exchange_id = None
        self._selected_exchange_stage = None
        self._refresh_pending_table()

    # --- Interceptacion de WebSocket -----------------------------------
    def _refresh_ws_pending_table(self) -> None:
        pending = self.ws_interception.list_pending()
        self.ws_pending_table.setRowCount(0)
        for frame in pending:
            row = self.ws_pending_table.rowCount()
            self.ws_pending_table.insertRow(row)
            self.ws_pending_table.setItem(row, 0, QTableWidgetItem(str(frame.id)))
            self.ws_pending_table.setItem(row, 1, QTableWidgetItem(frame.connection_id))
            arrow = "Cliente -> Servidor" if frame.direction == "client_to_server" else "Servidor -> Cliente"
            self.ws_pending_table.setItem(row, 2, QTableWidgetItem(arrow))
            self.ws_pending_table.setItem(row, 3, QTableWidgetItem(frame.opcode_name))

    def _load_selected_ws_frame(self) -> None:
        row = self.ws_pending_table.currentRow()
        if row < 0:
            self._selected_ws_frame_id = None
            return
        frame_id = int(self.ws_pending_table.item(row, 0).text())
        self._selected_ws_frame_id = frame_id
        frame = next((f for f in self.ws_interception.list_pending() if f.id == frame_id), None)
        if frame is None:
            return
        if frame.opcode_name == "text":
            self.ws_frame_editor.setPlainText(frame.payload.decode("utf-8", errors="replace"))
        else:
            self.ws_frame_editor.setPlainText(frame.payload.hex())

    def _resolve_selected_ws_frame(self, action: str) -> None:
        if self._selected_ws_frame_id is None:
            QMessageBox.information(self, "Nada seleccionado", "Selecciona un mensaje de WebSocket pausado.")
            return
        edited_payload = None
        if action == "forward":
            frame = next(
                (f for f in self.ws_interception.list_pending() if f.id == self._selected_ws_frame_id), None
            )
            text = self.ws_frame_editor.toPlainText()
            if frame is not None and frame.opcode_name != "text":
                try:
                    edited_payload = bytes.fromhex(text.strip())
                except ValueError:
                    edited_payload = None  # hex invalido: se reenvia el payload original sin editar
            else:
                edited_payload = text.encode("utf-8")
        self.ws_interception.resolve(self._selected_ws_frame_id, action, edited_payload=edited_payload)
        self._selected_ws_frame_id = None
        self.ws_frame_editor.clear()
        self._refresh_ws_pending_table()

    # --- Transacciones del proxy ---------------------------------------
    def _on_proxy_transaction(self, record: TransactionRecord) -> None:
        if self.project is None:
            return
        self.project.record_transaction(
            method=record.method,
            url=record.url,
            request_headers=record.request_headers,
            request_body=record.request_body,
            status_code=record.status_code,
            response_headers=record.response_headers,
            response_body=record.response_body,
            response_size=record.response_size,
            duration_ms=record.duration_ms,
            error=record.error,
            source="proxy",
        )
        self._append_recent_row(record)
        self.on_transaction_saved()

    def _append_recent_row(self, record: TransactionRecord) -> None:
        row = 0
        self.recent_table.insertRow(row)
        self.recent_table.setItem(row, 0, QTableWidgetItem(record.method))
        self.recent_table.setItem(row, 1, QTableWidgetItem(record.url))
        status = str(record.status_code) if record.status_code else (record.error or "-")
        status_item = QTableWidgetItem(status)
        color = _status_color(record.status_code, record.error)
        if color:
            status_item.setForeground(QColor(color))
        self.recent_table.setItem(row, 2, status_item)
        self.recent_table.setItem(row, 3, QTableWidgetItem(f"{record.duration_ms:.0f}"))
        if self.recent_table.rowCount() > 200:
            self.recent_table.removeRow(self.recent_table.rowCount() - 1)

    # --- Historial WebSocket -------------------------------------------
    def _on_websocket_message(self, record: WebSocketMessageRecord) -> None:
        if self.project is not None:
            self.project.record_websocket_message(
                connection_id=record.connection_id,
                url=record.url,
                direction=record.direction,
                opcode=record.opcode,
                payload_preview=record.payload_preview,
                payload_size=record.payload_size,
            )
        row = 0
        self.ws_table.insertRow(row)
        arrow = "-> servidor" if record.direction == "client_to_server" else "<- servidor"
        self.ws_table.setItem(row, 0, QTableWidgetItem(record.connection_id))
        self.ws_table.setItem(row, 1, QTableWidgetItem(arrow))
        self.ws_table.setItem(row, 2, QTableWidgetItem(record.opcode))
        self.ws_table.setItem(row, 3, QTableWidgetItem(record.payload_preview))
        self.ws_table.setItem(row, 4, QTableWidgetItem(str(record.payload_size)))
        if self.ws_table.rowCount() > 300:
            self.ws_table.removeRow(self.ws_table.rowCount() - 1)
