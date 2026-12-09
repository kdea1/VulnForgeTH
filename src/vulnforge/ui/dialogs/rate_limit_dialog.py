"""Dialogo para correr una prueba de rate limiting (ver
core.scanner.rate_limit) sobre UNA transaccion ya capturada: repite la
misma solicitud N veces SEGUIDAS y muestra si en algun momento aparecio
una senal de limitacion (429, mensaje de bloqueo/CAPTCHA). El motor
nunca afirma por si solo que falta proteccion - solo que no vio
ninguna senal visible en los intentos probados.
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


class _RateLimitWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, transaction_id: int, attempts: int, confirm_mutating: bool, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction_id = transaction_id
        self.attempts = attempts
        self.confirm_mutating = confirm_mutating

    def run(self) -> None:
        try:
            result = self.project.run_rate_limit_probe(
                self.transaction_id, attempts=self.attempts, confirm_mutating=self.confirm_mutating
            )
            if result is None:
                self.finished_error.emit("La transaccion ya no existe.")
            else:
                self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class RateLimitDialog(QDialog):
    def __init__(self, project: OpenProject, transaction, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction = transaction
        self._worker: _RateLimitWorker | None = None

        self.setWindowTitle("Probar rate limiting / anti-fuerza-bruta")
        self.setObjectName("Wizard")
        self.resize(600, 460)

        layout = QVBoxLayout(self)

        intro = QLabel(
            f"Se va a repetir esta solicitud en secuencia:\n{transaction.method} {transaction.url}\n\n"
            "Util para endpoints de login, verificacion de OTP o reseteo de contrasena. Busca una "
            "senal visible de limitacion (codigo 429, mensaje de bloqueo/CAPTCHA) entre los intentos."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        config_row = QHBoxLayout()
        config_row.addWidget(QLabel("Intentos consecutivos:"))
        self.attempts_spin = QSpinBox()
        self.attempts_spin.setRange(2, 200)
        self.attempts_spin.setValue(15)
        config_row.addWidget(self.attempts_spin)
        config_row.addStretch(1)
        layout.addLayout(config_row)

        is_mutating = transaction.method.upper() not in ("GET", "HEAD")
        self.confirm_checkbox = QCheckBox(
            f"Confirmo que quiero repetir un {transaction.method} real varias veces (puede disparar un "
            "bloqueo de cuenta real u otro efecto no deseado)"
        )
        self.confirm_checkbox.setVisible(is_mutating)
        layout.addWidget(self.confirm_checkbox)

        self.run_btn = QPushButton("Correr prueba")
        self.run_btn.clicked.connect(self._run)
        layout.addWidget(self.run_btn)

        self.note_label = QLabel("")
        self.note_label.setWordWrap(True)
        layout.addWidget(self.note_label)

        self.results_table = QTableWidget(0, 3)
        self.results_table.setHorizontalHeaderLabels(["#", "Codigo", "Duracion (ms)"])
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
        self._worker = _RateLimitWorker(
            self.project, self.transaction.id, self.attempts_spin.value(), self.confirm_checkbox.isChecked()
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
            code_text = str(attempt.status_code) if attempt.status_code else (attempt.error or "-")
            if attempt.looked_throttled:
                code_text += " (senal de limitacion)"
            self.results_table.setItem(row, 1, QTableWidgetItem(code_text))
            self.results_table.setItem(row, 2, QTableWidgetItem(f"{attempt.duration_ms:.1f}"))
        if result.attempts and not result.throttle_detected:
            QMessageBox.warning(self, "Posible falta de rate limiting", result.note)

    def _on_error(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.note_label.setText("")
        QMessageBox.warning(self, "Error", message)
