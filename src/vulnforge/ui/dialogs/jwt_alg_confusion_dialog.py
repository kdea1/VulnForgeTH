"""Dialogo para correr la prueba de JWT Algorithm Confusion RS256->HS256
(ver core.scanner.jwt_alg_confusion) sobre UNA transaccion ya
capturada: el analista pega la clave publica RSA del servicio (PEM) y
el dialogo reforja el JWT de esa solicitud con alg=HS256 firmado con
esa clave, reenviando la solicitud original para ver si el servidor
la acepta igual.
"""
from __future__ import annotations

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from vulnforge.core.project_manager import OpenProject


class _JwtAlgConfusionWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, transaction_id: int, public_key_pem: str, confirm_mutating: bool, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction_id = transaction_id
        self.public_key_pem = public_key_pem
        self.confirm_mutating = confirm_mutating

    def run(self) -> None:
        try:
            result = self.project.run_jwt_alg_confusion_probe(
                self.transaction_id, self.public_key_pem, confirm_mutating=self.confirm_mutating
            )
            if result is None:
                self.finished_error.emit("La transaccion ya no existe.")
            else:
                self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class JwtAlgConfusionDialog(QDialog):
    def __init__(self, project: OpenProject, transaction, parent=None):
        super().__init__(parent)
        self.project = project
        self.transaction = transaction
        self._worker: _JwtAlgConfusionWorker | None = None

        self.setWindowTitle("Probar JWT Algorithm Confusion (RS256 -> HS256)")
        self.setObjectName("Wizard")
        self.resize(640, 420)

        layout = QVBoxLayout(self)

        intro = QLabel(
            f"Se va a buscar un JWT firmado con RS256 en esta solicitud y reenviarla "
            f"con el token reforjado (alg=HS256, firmado con la clave publica):\n"
            f"{transaction.method} {transaction.url}\n\n"
            "Pega la clave publica RSA del servicio en formato PEM (la que usa para verificar "
            "tokens RS256 - no es secreta, suele estar en un endpoint JWKS o en la documentacion)."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        self.public_key_input = QPlainTextEdit()
        self.public_key_input.setPlaceholderText("-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----")
        self.public_key_input.setMaximumHeight(140)
        layout.addWidget(self.public_key_input)

        is_mutating = transaction.method.upper() not in ("GET", "HEAD")
        self.confirm_checkbox = QCheckBox(
            f"Confirmo que quiero reenviar un {transaction.method} real con el token forjado"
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
        public_key_pem = self.public_key_input.toPlainText().strip()
        if not public_key_pem:
            QMessageBox.warning(self, "Clave publica requerida", "Pega la clave publica RSA en formato PEM.")
            return
        is_mutating = self.transaction.method.upper() not in ("GET", "HEAD")
        if is_mutating and not self.confirm_checkbox.isChecked():
            QMessageBox.warning(
                self, "Confirmacion requerida",
                "Este metodo no es idempotente: tilda la casilla de confirmacion antes de correrlo.",
            )
            return
        self.run_btn.setEnabled(False)
        self.result_label.setText("Corriendo...")
        self._worker = _JwtAlgConfusionWorker(
            self.project, self.transaction.id, public_key_pem, self.confirm_checkbox.isChecked()
        )
        self._worker.finished_ok.connect(self._on_done)
        self._worker.finished_error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result) -> None:
        self.run_btn.setEnabled(True)
        self.result_label.setText(result.note)
        if result.ran and result.bypass_likely:
            QMessageBox.warning(self, "Posible JWT Algorithm Confusion", result.note)

    def _on_error(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.result_label.setText("")
        QMessageBox.warning(self, "Error", message)
