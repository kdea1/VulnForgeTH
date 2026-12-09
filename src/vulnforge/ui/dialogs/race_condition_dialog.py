"""Dialogo para correr una prueba de condicion de carrera (ver
core.scanner.race_condition) sobre UNA transaccion ya capturada: repite
la misma solicitud N veces en paralelo, sincronizadas con una barrera,
y muestra la distribucion de respuestas para que el analista confirme
manualmente si hay una ventana de carrera real (el motor nunca lo
afirma por si solo, solo senala un indicio).
"""
from __future__ import annotations

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from vulnforge.core.project_manager import OpenProject


class _RaceConditionWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, transaction_id: int, concurrency: int, confirm_mutating: bool, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction_id = transaction_id
        self.concurrency = concurrency
        self.confirm_mutating = confirm_mutating

    def run(self) -> None:
        try:
            result = self.project.run_race_condition_probe(
                self.transaction_id, concurrency=self.concurrency, confirm_mutating=self.confirm_mutating
            )
            if result is None:
                self.finished_error.emit("La transaccion ya no existe.")
            else:
                self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class RaceConditionDialog(QDialog):
    def __init__(self, project: OpenProject, transaction, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction = transaction
        self._worker: _RaceConditionWorker | None = None

        self.setWindowTitle("Probar condicion de carrera")
        self.setObjectName("Wizard")
        self.resize(600, 460)

        layout = QVBoxLayout(self)

        intro = QLabel(
            f"Se va a repetir exactamente esta solicitud en paralelo:\n{transaction.method} {transaction.url}\n\n"
            "Util para cupones de un solo uso, limites de retiro/canje, etc. - no es una tecnica de "
            "single-packet real (ver docstring del motor), es una aproximacion con hilos sincronizados "
            "por una barrera, suficiente para la mayoria de ventanas de carrera reales."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        config_row = QHBoxLayout()
        config_row.addWidget(QLabel("Solicitudes en paralelo:"))
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(2, 100)
        self.concurrency_spin.setValue(20)
        config_row.addWidget(self.concurrency_spin)
        config_row.addStretch(1)
        layout.addLayout(config_row)

        is_mutating = transaction.method.upper() not in ("GET", "HEAD")
        self.confirm_checkbox = QCheckBox(
            f"Confirmo que quiero repetir un {transaction.method} real {self.concurrency_spin.value()} veces "
            "(puede crear efectos reales duplicados: ordenes, cargos, cupones canjeados, etc.)"
        )
        self.confirm_checkbox.setVisible(is_mutating)
        layout.addWidget(self.confirm_checkbox)

        self.run_btn = QPushButton("Correr prueba")
        self.run_btn.clicked.connect(self._run)
        layout.addWidget(self.run_btn)

        self.note_label = QLabel("")
        self.note_label.setWordWrap(True)
        layout.addWidget(self.note_label)

        self.results_table = QTableWidget(0, 4)
        self.results_table.setHorizontalHeaderLabels(["#", "Codigo", "Duracion (ms)", "Bytes"])
        self.results_table.setAlternatingRowColors(True)
        layout.addWidget(self.results_table, stretch=1)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Cerrar")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)

    def _run(self) -> None:
        is_mutating = self.transaction.method.upper() not in ("GET", "HEAD")
        if is_mutating and not self.confirm_checkbox.isChecked():
            QMessageBox.warning(
                self, "Confirmacion requerida",
                "Este metodo no es idempotente: tilda la casilla de confirmacion antes de correrlo.",
            )
            return
        self.run_btn.setEnabled(False)
        self.note_label.setText("Corriendo...")
        self._worker = _RaceConditionWorker(
            self.project, self.transaction.id, self.concurrency_spin.value(), self.confirm_checkbox.isChecked()
        )
        self._worker.finished_ok.connect(self._on_done)
        self._worker.finished_error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result) -> None:
        self.run_btn.setEnabled(True)
        self.note_label.setText(result.note)
        self.results_table.setRowCount(len(result.attempts))
        for row, attempt in enumerate(result.attempts):
            self.results_table.setItem(row, 0, QTableWidgetItem(str(attempt.index)))
            self.results_table.setItem(
                row, 1, QTableWidgetItem(str(attempt.status_code) if attempt.status_code else (attempt.error or "-"))
            )
            self.results_table.setItem(row, 2, QTableWidgetItem(f"{attempt.duration_ms:.1f}"))
            self.results_table.setItem(row, 3, QTableWidgetItem(str(attempt.response_length)))
        if result.suspected_race_condition:
            QMessageBox.warning(self, "Posible condicion de carrera", result.note)

    def _on_error(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.note_label.setText("")
        QMessageBox.warning(self, "Error", message)
