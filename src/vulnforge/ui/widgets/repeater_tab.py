"""Una pestana independiente del Repeater: editor + respuesta + historial
de envios de esa pestana (seleccionable para volver a ver una respuesta
anterior sin reenviar).
"""
from __future__ import annotations

from typing import Callable

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.http_client import VulnForgeHttpClient
from vulnforge.core.project_manager import OpenProject
from vulnforge.core.repeater_history import RepeaterEntry, RepeaterHistoryStore
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.http_editor import HttpRequestEditor, HttpResponseViewer
from vulnforge.ui.widgets.http_worker import HttpRequestWorker
from vulnforge.ui.widgets.status_colors import status_color as _status_color


class RepeaterRequestTab(QWidget):
    def __init__(
        self,
        tab_label: str,
        history_store: RepeaterHistoryStore,
        on_entry_added: Callable[[RepeaterEntry], None],
        on_transaction_saved: Callable[[], None],
    ):
        super().__init__()
        self.tab_label = tab_label
        self.history_store = history_store
        self.on_entry_added = on_entry_added
        self.on_transaction_saved = on_transaction_saved
        self.project: OpenProject | None = None
        self._worker: HttpRequestWorker | None = None

        layout = QVBoxLayout(self)

        toolbar = QHBoxLayout()
        self.send_btn = QPushButton("Enviar")
        self.send_btn.clicked.connect(self._send_request)
        self.curl_btn = QPushButton("Copiar como cURL")
        self.curl_btn.clicked.connect(self._copy_curl)
        toolbar.addWidget(self.send_btn)
        toolbar.addWidget(self.curl_btn)
        toolbar.addStretch(1)
        layout.addLayout(toolbar)

        splitter = QSplitter()
        self.request_editor = HttpRequestEditor()
        self.response_viewer = HttpResponseViewer()
        splitter.addWidget(self.request_editor)
        splitter.addWidget(self.response_viewer)
        layout.addWidget(splitter, stretch=1)

        history_card, history_layout = _card("Historial de esta pestana (clic para ver una respuesta anterior)")
        self.history_table = QTableWidget(0, 4)
        self.history_table.setHorizontalHeaderLabels(["#", "Hora", "Estado", "Tiempo (ms)"])
        self.history_table.setMaximumHeight(130)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.itemSelectionChanged.connect(self._show_selected_history)
        history_layout.addWidget(self.history_table)
        layout.addWidget(history_card)

    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self.send_btn.setEnabled(project is not None)

    def set_tab_label(self, label: str) -> None:
        self.tab_label = label

    def load_request(self, method: str, url: str, headers: dict, body: str) -> None:
        self.request_editor.method_combo.setCurrentText(method)
        self.request_editor.url_input.setText(url)
        self.request_editor.set_headers_dict(headers)
        self.request_editor.body_edit.setPlainText(body)

    # ------------------------------------------------------------------
    def _send_request(self) -> None:
        if self.project is None:
            return
        url = self.request_editor.url_input.text().strip()
        if not url:
            QMessageBox.warning(self, "URL requerida", "Ingresa una URL de destino.")
            return

        client = VulnForgeHttpClient(self.project.scope_manager())
        self.send_btn.setEnabled(False)
        self._worker = HttpRequestWorker(
            client,
            self.request_editor.method_combo.currentText(),
            url,
            self.request_editor.headers_dict(),
            self.request_editor.body_edit.toPlainText(),
        )
        self._worker.finished_ok.connect(self._on_result)
        self._worker.finished_error.connect(self._on_error)
        self._worker.start()

    def _on_result(self, result) -> None:
        self.send_btn.setEnabled(True)
        self.response_viewer.display(
            result.status_code,
            result.duration_ms,
            result.response_size,
            result.response_headers,
            result.response_body,
            result.error,
        )
        if self.project is not None:
            self.project.record_transaction(
                method=result.method,
                url=result.url,
                request_headers=result.request_headers,
                request_body=result.request_body,
                status_code=result.status_code,
                response_headers=result.response_headers,
                response_body=result.response_body,
                response_size=result.response_size,
                duration_ms=result.duration_ms,
                error=result.error,
                source="repeater",
            )
            self.on_transaction_saved()

        entry = self.history_store.add(
            tab_label=self.tab_label,
            method=result.method,
            url=result.url,
            request_headers=result.request_headers,
            request_body=result.request_body,
            status_code=result.status_code,
            response_headers=result.response_headers,
            response_body=result.response_body,
            response_size=result.response_size,
            duration_ms=result.duration_ms,
            error=result.error,
        )
        self._append_history_row(entry)
        self.on_entry_added(entry)

    def _on_error(self, message: str) -> None:
        self.send_btn.setEnabled(True)
        QMessageBox.warning(self, "Solicitud bloqueada", message)

    def _copy_curl(self) -> None:
        from PySide6.QtWidgets import QApplication

        QApplication.clipboard().setText(self.request_editor.to_cli_curl())

    # --- Historial de esta pestana --------------------------------------
    def _append_history_row(self, entry: RepeaterEntry) -> None:
        row = 0
        self.history_table.insertRow(row)
        self.history_table.setItem(row, 0, QTableWidgetItem(str(entry.id)))
        self.history_table.setItem(row, 1, QTableWidgetItem(entry.created_at.strftime("%H:%M:%S")))
        status = str(entry.status_code) if entry.status_code else (entry.error or "ERR")
        status_item = QTableWidgetItem(status)
        color = _status_color(entry.status_code, entry.error)
        if color:
            status_item.setForeground(QColor(color))
        self.history_table.setItem(row, 2, status_item)
        self.history_table.setItem(row, 3, QTableWidgetItem(f"{entry.duration_ms:.0f}"))

    def _show_selected_history(self) -> None:
        row = self.history_table.currentRow()
        if row < 0:
            return
        entry_id = int(self.history_table.item(row, 0).text())
        entry = self.history_store.get(entry_id)
        if entry is None:
            return
        self.response_viewer.display(
            entry.status_code,
            entry.duration_ms,
            entry.response_size,
            entry.response_headers,
            entry.response_body,
            entry.error,
        )
