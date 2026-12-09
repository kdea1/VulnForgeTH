"""Panel del Collaborator local: arranca/detiene el servidor DNS+HTTP
de core.collaborator.server, genera payloads (hostnames unicos) para
pegar en cualquier lado (Repeater, Intruder, un campo de formulario) y
muestra las interacciones que van llegando. Mismo flujo de uso que el
cliente de Burp Collaborator, pero local - ver el docstring del
servidor para la limitacion honesta de alcance (solo funciona si el
objetivo puede alcanzar esta maquina).
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from vulnforge.core.collaborator.server import LocalCollaboratorServer


class CollaboratorDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.server = LocalCollaboratorServer()
        self._payloads: list[str] = []

        self.setWindowTitle("Collaborator local (OOB)")
        self.setObjectName("Wizard")
        self.resize(700, 540)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Servidor DNS+HTTP que corre en ESTA maquina para confirmar interacciones fuera de banda "
            "(SSRF/XXE ciego, inyeccion de comandos que solo dispara un nslookup/curl). NO es el "
            "Collaborator publico de Burp (ese tiene dominio propio en internet): esto solo detecta "
            "una interaccion si el objetivo puede alcanzar esta maquina - laboratorio local, VPN "
            "compartida, o una red donde controlas el DNS."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        control_row = QHBoxLayout()
        self.start_btn = QPushButton("Iniciar servidor")
        self.start_btn.clicked.connect(self._toggle_server)
        self.status_label = QLabel("Detenido")
        control_row.addWidget(self.start_btn)
        control_row.addWidget(self.status_label)
        control_row.addStretch(1)
        layout.addLayout(control_row)

        payload_row = QHBoxLayout()
        self.new_payload_btn = QPushButton("Generar payload nuevo")
        self.new_payload_btn.clicked.connect(self._generate_payload)
        payload_row.addWidget(self.new_payload_btn)
        payload_row.addStretch(1)
        layout.addLayout(payload_row)

        self.payload_list = QListWidget()
        self.payload_list.setMaximumHeight(90)
        layout.addWidget(self.payload_list)

        self.interactions_table = QTableWidget(0, 4)
        self.interactions_table.setHorizontalHeaderLabels(["Tipo", "Payload", "Detalle", "Origen"])
        self.interactions_table.setAlternatingRowColors(True)
        layout.addWidget(self.interactions_table, stretch=1)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Cerrar")
        close_btn.clicked.connect(self._on_close)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)

        self._timer = QTimer(self)
        self._timer.setInterval(800)
        self._timer.timeout.connect(self._refresh_interactions)
        self._timer.start()

    def _toggle_server(self) -> None:
        if self.server.http_port is not None or self.server.dns_port is not None:
            self.server.stop()
            self.start_btn.setText("Iniciar servidor")
            self.status_label.setText("Detenido")
            return

        self.server.start_http(port=0)
        self.server.start_dns()  # intenta el puerto 53 estandar; cae a uno alternativo si falla
        self.start_btn.setText("Detener servidor")
        status = f"HTTP en 0.0.0.0:{self.server.http_port}"
        if self.server.dns_port is not None:
            status += f"  ·  DNS en 0.0.0.0:{self.server.dns_port}"
        if self.server.dns_error:
            status += f"  ·  {self.server.dns_error}"
        self.status_label.setText(status)

    def _generate_payload(self) -> None:
        if self.server.http_port is None:
            self.new_payload_btn.setEnabled(False)
            self.status_label.setText("Inicia el servidor primero.")
            self.new_payload_btn.setEnabled(True)
            return
        payload_id = self.server.new_payload()
        self._payloads.append(payload_id)
        http_url = f"http://{self.server.answer_ip}:{self.server.http_port}/{payload_id}"
        self.payload_list.addItem(f"{payload_id}  ->  HTTP: {http_url}")
        if self.server.dns_port is not None:
            dns_hint = (
                f"{payload_id}.collab.local"
                if self.server.dns_port == 53
                else f"{payload_id}.collab.local (resolver debe apuntar a {self.server.answer_ip}:{self.server.dns_port})"
            )
            self.payload_list.addItem(f"{payload_id}  ->  DNS: {dns_hint}")

    def _refresh_interactions(self) -> None:
        interactions = self.server.list_interactions()
        self.interactions_table.setRowCount(len(interactions))
        for row, interaction in enumerate(interactions):
            self.interactions_table.setItem(row, 0, QTableWidgetItem(interaction.kind))
            self.interactions_table.setItem(row, 1, QTableWidgetItem(interaction.identifier))
            self.interactions_table.setItem(row, 2, QTableWidgetItem(interaction.detail))
            self.interactions_table.setItem(row, 3, QTableWidgetItem(interaction.source))

    def _on_close(self) -> None:
        self.accept()

    def closeEvent(self, event) -> None:  # noqa: N802 - metodo de Qt
        self.server.stop()
        super().closeEvent(event)
