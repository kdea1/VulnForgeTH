"""Dialogo para correr una prueba de Session Fixation (ver
core.scanner.session_fixation) sobre UNA transaccion de login ya
capturada: reenvia la solicitud exacta y compara el identificador de
sesion antes/despues. El motor nunca afirma por si solo que hay
fixation confirmado - solo que el identificador no cambio, lo cual
queda en confianza POTENTIAL.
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
    QVBoxLayout,
)

from vulnforge.core.project_manager import OpenProject


class _SessionFixationWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, transaction_id: int, confirm_mutating: bool, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction_id = transaction_id
        self.confirm_mutating = confirm_mutating

    def run(self) -> None:
        try:
            result = self.project.run_session_fixation_probe(
                self.transaction_id, confirm_mutating=self.confirm_mutating
            )
            if result is None:
                self.finished_error.emit("La transaccion ya no existe.")
            else:
                self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class SessionFixationDialog(QDialog):
    def __init__(self, project: OpenProject, transaction, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction = transaction
        self._worker: _SessionFixationWorker | None = None

        self.setWindowTitle("Probar Session Fixation")
        self.setObjectName("Wizard")
        self.resize(640, 380)

        layout = QVBoxLayout(self)

        intro = QLabel(
            f"Se va a reenviar esta solicitud (deberia ser un login u otra que autentique):\n"
            f"{transaction.method} {transaction.url}\n\n"
            "Compara el identificador de sesion (cookie sessionid/session/phpsessid/jsessionid/sid/"
            "connect.sid) que el cliente ya tenia ANTES de esta solicitud contra el que la respuesta "
            "deja vigente DESPUES. Si no cambia, el servidor no esta rotando la sesion al autenticar."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        is_mutating = transaction.method.upper() not in ("GET", "HEAD")
        self.confirm_checkbox = QCheckBox(
            f"Confirmo que quiero reenviar un {transaction.method} real (puede crear un segundo login/efecto real)"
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
        layout.addWidget(self.result_label, stretch=1)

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
        self._worker = _SessionFixationWorker(
            self.project, self.transaction.id, self.confirm_checkbox.isChecked()
        )
        self._worker.finished_ok.connect(self._on_done)
        self._worker.finished_error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result) -> None:
        self.run_btn.setEnabled(True)
        self.result_label.setText(result.note)
        if result.ran and result.session_fixation_suspected:
            QMessageBox.warning(self, "Posible Session Fixation", result.note)

    def _on_error(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.result_label.setText("")
        QMessageBox.warning(self, "Error", message)
