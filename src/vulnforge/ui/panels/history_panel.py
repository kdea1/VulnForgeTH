"""Panel HTTP History: lista las transacciones guardadas del proyecto,
con busqueda en vivo y filtros (metodo, codigo, origen, host, cuerpos).

El filtrado en si vive en `core.filters` (sin Qt, con pruebas propias);
este panel solo arma el filtro desde los controles y pinta las filas.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.filters import TransactionFilter, matches_transaction
from vulnforge.core.project_manager import OpenProject
from vulnforge.ui.dialogs.business_logic_dialog import BusinessLogicDialog
from vulnforge.ui.dialogs.history_compare_dialog import HistoryCompareDialog
from vulnforge.ui.dialogs.race_condition_dialog import RaceConditionDialog
from vulnforge.ui.dialogs.rate_limit_dialog import RateLimitDialog
from vulnforge.ui.dialogs.session_fixation_dialog import SessionFixationDialog
from vulnforge.ui.dialogs.jwt_alg_confusion_dialog import JwtAlgConfusionDialog
from vulnforge.ui.widgets.cards import make_card
from vulnforge.ui.widgets.status_colors import method_color, status_color

# Se buscan coincidencias en TODO el historial, pero se pintan como mucho
# estas filas: miles de filas en una QTableWidget congelan la interfaz.
MAX_ROWS_SHOWN = 2000

_METHODS = ["Todos", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_STATUSES = [("Todos", ""), ("2xx", "2xx"), ("3xx", "3xx"), ("4xx", "4xx"), ("5xx", "5xx"),
             ("Error / sin respuesta", "error")]
_SOURCES = [("Todos", ""), ("Proxy", "proxy"), ("Repeater", "repeater"), ("Crawler", "crawler"),
            ("Manual", "manual")]


class HistoryPanel(QWidget):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.project: OpenProject | None = None
        self._transactions: list = []
        self._shown_transactions: list = []

        layout = QVBoxLayout(self)
        title = QLabel("HTTP History")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        filter_card, filter_layout = make_card("Buscar y filtrar")
        row1 = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar en metodo, URL o codigo... (varias palabras = todas)")
        self.search_input.setClearButtonEnabled(True)
        self.bodies_checkbox = QCheckBox("Buscar tambien en los cuerpos")
        refresh_btn = QPushButton("Actualizar")
        refresh_btn.clicked.connect(self.refresh)
        row1.addWidget(self.search_input, stretch=1)
        row1.addWidget(self.bodies_checkbox)
        row1.addWidget(refresh_btn)
        filter_layout.addLayout(row1)

        row2 = QHBoxLayout()
        self.method_combo = QComboBox()
        self.method_combo.addItems(_METHODS)
        self.status_combo = QComboBox()
        for label, value in _STATUSES:
            self.status_combo.addItem(label, value)
        self.source_combo = QComboBox()
        for label, value in _SOURCES:
            self.source_combo.addItem(label, value)
        self.host_input = QLineEdit()
        self.host_input.setPlaceholderText("host contiene...")
        self.host_input.setClearButtonEnabled(True)
        clear_btn = QPushButton("Limpiar filtros")
        clear_btn.clicked.connect(self._clear_filters)
        row2.addWidget(QLabel("Metodo:"))
        row2.addWidget(self.method_combo)
        row2.addWidget(QLabel("Estado:"))
        row2.addWidget(self.status_combo)
        row2.addWidget(QLabel("Origen:"))
        row2.addWidget(self.source_combo)
        row2.addWidget(self.host_input, stretch=1)
        row2.addWidget(clear_btn)
        filter_layout.addLayout(row2)

        self.count_label = QLabel("")
        self.count_label.setObjectName("CardCaption")
        filter_layout.addWidget(self.count_label)
        layout.addWidget(filter_card)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["#", "Metodo", "URL", "Estado", "Tamano", "Tiempo (ms)", "Origen"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        layout.addWidget(self.table, stretch=1)

        compare_row = QHBoxLayout()
        compare_hint = QLabel(
            "Comparador de respuestas: selecciona exactamente 2 filas (Ctrl+clic) de cualquier "
            "origen -Proxy, Crawler, Repeater o manual- y compara su estado, encabezados y cuerpo."
        )
        compare_hint.setObjectName("CardCaption")
        compare_hint.setWordWrap(True)
        self.compare_btn = QPushButton("Comparar 2 seleccionadas")
        self.compare_btn.clicked.connect(self._compare_selected)
        self.race_condition_btn = QPushButton("Probar condicion de carrera (1 seleccionada)")
        self.race_condition_btn.clicked.connect(self._test_race_condition)
        self.rate_limit_btn = QPushButton("Probar rate limiting (1 seleccionada)")
        self.rate_limit_btn.clicked.connect(self._test_rate_limit)
        self.session_fixation_btn = QPushButton("Probar Session Fixation (1 seleccionada)")
        self.session_fixation_btn.clicked.connect(self._test_session_fixation)
        self.jwt_alg_confusion_btn = QPushButton("Probar JWT Algorithm Confusion (1 seleccionada)")
        self.jwt_alg_confusion_btn.clicked.connect(self._test_jwt_alg_confusion)
        self.business_logic_btn = QPushButton("Probar logica de negocio (1 seleccionada)")
        self.business_logic_btn.clicked.connect(self._test_business_logic)
        compare_row.addWidget(compare_hint, stretch=1)
        compare_row.addWidget(self.compare_btn)
        compare_row.addWidget(self.race_condition_btn)
        compare_row.addWidget(self.rate_limit_btn)
        compare_row.addWidget(self.session_fixation_btn)
        compare_row.addWidget(self.jwt_alg_confusion_btn)
        compare_row.addWidget(self.business_logic_btn)
        layout.addLayout(compare_row)

        # Busqueda "en vivo" pero sin repintar con cada tecla: espera a que
        # se deje de escribir un instante.
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(200)
        self._debounce.timeout.connect(self._apply_filter)
        self.search_input.textChanged.connect(self._debounce.start)
        self.host_input.textChanged.connect(self._debounce.start)
        self.bodies_checkbox.toggled.connect(self._apply_filter)
        self.method_combo.currentIndexChanged.connect(self._apply_filter)
        self.status_combo.currentIndexChanged.connect(self._apply_filter)
        self.source_combo.currentIndexChanged.connect(self._apply_filter)

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self.refresh()

    def refresh(self) -> None:
        # Se llama con cada solicitud que guarda el proxy: si el panel no se
        # esta viendo, no se recarga todo el historial (seria lento con
        # trafico intenso); se marca pendiente y se recarga al entrar.
        if not self.isVisible():
            self._stale = True
            return
        self._stale = False
        self._transactions = self.project.list_transactions(limit=100_000) if self.project else []
        self._apply_filter()

    def showEvent(self, event) -> None:  # noqa: N802 - metodo de Qt
        super().showEvent(event)
        if getattr(self, "_stale", True):
            self.refresh()

    def current_filter(self) -> TransactionFilter:
        method = self.method_combo.currentText()
        return TransactionFilter(
            text=self.search_input.text(),
            methods=set() if method == "Todos" else {method},
            status=self.status_combo.currentData() or "",
            host=self.host_input.text(),
            source=self.source_combo.currentData() or "",
            include_bodies=self.bodies_checkbox.isChecked(),
        )

    def _clear_filters(self) -> None:
        for widget in (self.search_input, self.host_input):
            widget.blockSignals(True)
            widget.clear()
            widget.blockSignals(False)
        for combo in (self.method_combo, self.status_combo, self.source_combo):
            combo.blockSignals(True)
            combo.setCurrentIndex(0)
            combo.blockSignals(False)
        self.bodies_checkbox.blockSignals(True)
        self.bodies_checkbox.setChecked(False)
        self.bodies_checkbox.blockSignals(False)
        self._apply_filter()

    def _apply_filter(self) -> None:
        flt = self.current_filter()
        matching = [tx for tx in self._transactions if matches_transaction(tx, flt)]
        shown = matching[:MAX_ROWS_SHOWN]
        self._shown_transactions = shown

        self.table.setRowCount(len(shown))
        for row, tx in enumerate(shown):
            self.table.setItem(row, 0, QTableWidgetItem(str(tx.id)))
            method_item = QTableWidgetItem(tx.method)
            color = method_color(tx.method)
            if color:
                method_item.setForeground(QColor(color))
            self.table.setItem(row, 1, method_item)
            self.table.setItem(row, 2, QTableWidgetItem(tx.url))
            status_item = QTableWidgetItem(str(tx.status_code) if tx.status_code else (tx.error or "-"))
            color = status_color(tx.status_code, tx.error or "")
            if color:
                status_item.setForeground(QColor(color))
            self.table.setItem(row, 3, status_item)
            self.table.setItem(row, 4, QTableWidgetItem(str(tx.response_size)))
            self.table.setItem(row, 5, QTableWidgetItem(f"{tx.duration_ms:.0f}"))
            self.table.setItem(row, 6, QTableWidgetItem(tx.source))

        total = len(self._transactions)
        if not flt.is_active():
            text = f"{total} transaccion(es) en el historial."
        else:
            text = f"Mostrando {len(matching)} de {total} transaccion(es) que coinciden con el filtro."
        if len(matching) > MAX_ROWS_SHOWN:
            text += f" Se dibujan las primeras {MAX_ROWS_SHOWN}; afina la busqueda para ver el resto."
        self.count_label.setText(text)

    def _compare_selected(self) -> None:
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        if len(rows) != 2:
            QMessageBox.information(
                self, "Selecciona 2 filas",
                "Elegi exactamente 2 filas de la tabla (Ctrl+clic) para compararlas.",
            )
            return
        transaction_a = self._shown_transactions[rows[0]]
        transaction_b = self._shown_transactions[rows[1]]
        dialog = HistoryCompareDialog(transaction_a, transaction_b, parent=self)
        dialog.exec()

    def _test_race_condition(self) -> None:
        if self.project is None:
            return
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        if len(rows) != 1:
            QMessageBox.information(
                self, "Selecciona 1 fila",
                "Elegi exactamente 1 fila de la tabla: es la solicitud que se va a repetir en paralelo.",
            )
            return
        transaction = self._shown_transactions[rows[0]]
        dialog = RaceConditionDialog(self.project, transaction, parent=self)
        dialog.exec()

    def _test_rate_limit(self) -> None:
        if self.project is None:
            return
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        if len(rows) != 1:
            QMessageBox.information(
                self, "Selecciona 1 fila",
                "Elegi exactamente 1 fila de la tabla: es la solicitud que se va a repetir en secuencia.",
            )
            return
        transaction = self._shown_transactions[rows[0]]
        dialog = RateLimitDialog(self.project, transaction, parent=self)
        dialog.exec()

    def _test_session_fixation(self) -> None:
        if self.project is None:
            return
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        if len(rows) != 1:
            QMessageBox.information(
                self, "Selecciona 1 fila",
                "Elegi exactamente 1 fila de la tabla: deberia ser una solicitud de login u otra que autentique.",
            )
            return
        transaction = self._shown_transactions[rows[0]]
        dialog = SessionFixationDialog(self.project, transaction, parent=self)
        dialog.exec()

    def _test_jwt_alg_confusion(self) -> None:
        if self.project is None:
            return
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        if len(rows) != 1:
            QMessageBox.information(
                self, "Selecciona 1 fila",
                "Elegi exactamente 1 fila de la tabla: deberia llevar un JWT RS256 en sus encabezados.",
            )
            return
        transaction = self._shown_transactions[rows[0]]
        dialog = JwtAlgConfusionDialog(self.project, transaction, parent=self)
        dialog.exec()

    def _test_business_logic(self) -> None:
        if self.project is None:
            return
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        if len(rows) != 1:
            QMessageBox.information(
                self, "Selecciona 1 fila",
                "Elegi exactamente 1 fila de la tabla: deberia llevar un precio/monto o cantidad en el cuerpo.",
            )
            return
        transaction = self._shown_transactions[rows[0]]
        dialog = BusinessLogicDialog(self.project, transaction, parent=self)
        dialog.exec()
