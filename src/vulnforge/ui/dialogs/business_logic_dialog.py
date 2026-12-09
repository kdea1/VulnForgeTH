"""Dialogo para correr una prueba de manipulacion de parametros de
logica de negocio (ver core.scanner.business_logic) sobre UNA
transaccion ya capturada: reenvia variantes con precios/montos o
cantidades alterados y muestra si el servidor las acepto. El motor
nunca afirma por si solo que hay impacto real - solo que el servidor
respondio 2xx, lo cual queda en confianza POTENTIAL.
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
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from vulnforge.core.project_manager import OpenProject


class _BusinessLogicWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, transaction_id: int, confirm_mutating: bool, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction_id = transaction_id
        self.confirm_mutating = confirm_mutating

    def run(self) -> None:
        try:
            result = self.project.run_business_logic_probe(
                self.transaction_id, confirm_mutating=self.confirm_mutating
            )
            if result is None:
                self.finished_error.emit("La transaccion ya no existe.")
            else:
                self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class BusinessLogicDialog(QDialog):
    def __init__(self, project: OpenProject, transaction, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction = transaction
        self._worker: _BusinessLogicWorker | None = None

        self.setWindowTitle("Probar manipulacion de logica de negocio")
        self.setObjectName("Wizard")
        self.resize(680, 440)

        layout = QVBoxLayout(self)

        intro = QLabel(
            f"Se va a reenviar esta solicitud con campos de precio/monto o cantidad alterados:\n"
            f"{transaction.method} {transaction.url}\n\n"
            "Busca campos como price, amount, total, discount, quantity, qty (o sus equivalentes en "
            "espanol) en el cuerpo, y prueba precio en 0/negativo/irrisorio y cantidad negativa/cero. "
            "Primero reenvia la solicitud ORIGINAL sin modificar una vez (linea base, para no confundir "
            "un rechazo por validacion con una sesion vencida) y despues las variantes manipuladas. "
            "Un 2xx no prueba impacto real por si solo - confirma manualmente (ej. el monto final cobrado)."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        is_mutating = transaction.method.upper() not in ("GET", "HEAD")
        self.confirm_checkbox = QCheckBox(
            f"Confirmo que quiero reenviar varios {transaction.method} reales: una copia SIN modificar "
            "(linea base) y varias con valores manipulados (puede crear efectos reales: ej. ordenes "
            "duplicadas o con precio alterado)"
        )
        self.confirm_checkbox.setVisible(is_mutating)
        layout.addWidget(self.confirm_checkbox)

        run_row = QHBoxLayout()
        self.run_btn = QPushButton("Correr prueba")
        self.run_btn.clicked.connect(self._run)
        run_row.addWidget(self.run_btn)
        run_row.addStretch(1)
        layout.addLayout(run_row)

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        layout.addWidget(self.result_label)

        self.results_table = QTableWidget(0, 6)
        self.results_table.setHorizontalHeaderLabels(
            ["Campo", "Categoria", "Original", "Probado", "Codigo", "Resultado"]
        )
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
        self.result_label.setText("Corriendo...")
        self._worker = _BusinessLogicWorker(
            self.project, self.transaction.id, self.confirm_checkbox.isChecked()
        )
        self._worker.finished_ok.connect(self._on_done)
        self._worker.finished_error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result) -> None:
        self.run_btn.setEnabled(True)
        self.result_label.setText(result.note)
        self.results_table.setRowCount(len(result.attempts))
        for row, attempt in enumerate(result.attempts):
            self.results_table.setItem(row, 0, QTableWidgetItem(attempt.field_path))
            self.results_table.setItem(row, 1, QTableWidgetItem(attempt.category))
            self.results_table.setItem(row, 2, QTableWidgetItem(attempt.original_value))
            self.results_table.setItem(row, 3, QTableWidgetItem(attempt.tampered_value))
            self.results_table.setItem(
                row, 4, QTableWidgetItem(str(attempt.status_code) if attempt.status_code else (attempt.error or "-"))
            )
            if attempt.accepted:
                verdict = "ACEPTADO"
            elif attempt.rejected_in_body:
                verdict = "rechazado (en el cuerpo)"
            else:
                verdict = "rechazado"
            self.results_table.setItem(row, 5, QTableWidgetItem(verdict))
        if result.ran and result.suspected_issues:
            QMessageBox.warning(self, "Posible manipulacion de logica de negocio aceptada", result.note)

    def _on_error(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.result_label.setText("")
        QMessageBox.warning(self, "Error", message)
