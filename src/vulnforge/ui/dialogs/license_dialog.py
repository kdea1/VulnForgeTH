"""Dialogo para activar/ver/quitar la clave de licencia Pro (ver
core.licensing). Desbloquea el white-label de informes, el monitoreo
continuo y la creacion de tickets en GitHub/Jira - sin una clave valida,
esos botones quedan deshabilitados en sus paneles respectivos.
"""
from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from vulnforge.core.licensing.license_key import verify_license_key
from vulnforge.core.licensing.store import clear_license_key, current_license_status, load_license_key, save_license_key


class LicenseDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Licencia Pro")
        self.setObjectName("Wizard")
        self.resize(560, 260)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Una clave de licencia Pro desbloquea el white-label de informes, el monitoreo "
            "continuo y la creacion de tickets en GitHub/Jira. Se verifica localmente (sin "
            "conexion a internet) y queda guardada en esta maquina."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        self.status_label = QLabel("")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("VFTH-XXXXX-XXXXX-...")
        layout.addWidget(self.key_input)

        buttons_row = QHBoxLayout()
        self.activate_btn = QPushButton("Activar")
        self.activate_btn.clicked.connect(self._activate)
        self.remove_btn = QPushButton("Quitar licencia")
        self.remove_btn.setObjectName("SecondaryButton")
        self.remove_btn.clicked.connect(self._remove)
        buttons_row.addWidget(self.activate_btn)
        buttons_row.addWidget(self.remove_btn)
        buttons_row.addStretch(1)
        layout.addLayout(buttons_row)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Cerrar")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)

        self._refresh_status()

    def _refresh_status(self) -> None:
        status = current_license_status()
        existing_key = load_license_key()
        if status.valid:
            expires_text = f" (vence {status.expires})" if status.expires else " (sin vencimiento)"
            self.status_label.setText(f"Licencia activa a nombre de '{status.licensee}'{expires_text}.")
            self.remove_btn.setEnabled(True)
        elif existing_key:
            self.status_label.setText(f"Hay una clave guardada pero no es valida: {status.reason}.")
            self.remove_btn.setEnabled(True)
        else:
            self.status_label.setText("Sin licencia activada - las funciones Pro estan bloqueadas.")
            self.remove_btn.setEnabled(False)

    def _activate(self) -> None:
        key = self.key_input.text().strip()
        if not key:
            QMessageBox.warning(self, "Clave requerida", "Pega una clave de licencia.")
            return
        info = verify_license_key(key)
        if info is None:
            QMessageBox.warning(self, "Clave invalida", "Esa clave no se pudo verificar. Revisa que este completa.")
            return
        save_license_key(key)
        self.key_input.clear()
        self._refresh_status()
        if info.valid:
            QMessageBox.information(self, "Licencia activada", f"Licencia activada a nombre de '{info.licensee}'.")
        else:
            QMessageBox.warning(self, "Licencia vencida", info.reason)

    def _remove(self) -> None:
        clear_license_key()
        self._refresh_status()
