"""Dialogo de Monitoreo continuo: arma el .bat y la tarea programada de
Windows que corren `vulnforge monitor` solos, sin que el usuario tenga
que usar la terminal ni dejar la app abierta (ver
core.monitoring.scheduler, que es quien realmente sabe hablar con
schtasks). Antes esto solo se podia armar a mano por linea de
comandos; este dialogo es la misma receta documentada en
docs/ROADMAP.md, pero accesible desde la UI.

Honestidad de alcance: el Programador de Tareas de Windows es parte
del sistema operativo, asi que esto SOLO funciona en Windows - en
cualquier otro sistema el dialogo lo dice y deshabilita los botones de
accion en vez de fingir que funciono.
"""
from __future__ import annotations

import sys

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from vulnforge.core.monitoring import scheduler
from vulnforge.core.project_manager import OpenProject


class MonitoringDialog(QDialog):
    def __init__(self, project: OpenProject, parent=None):
        super().__init__(parent)
        self.project = project
        self.project_path = project.db.db_path

        self.setWindowTitle("Monitoreo continuo")
        self.setObjectName("Wizard")
        self.resize(640, 420)

        layout = QVBoxLayout(self)
        intro = QLabel(
            f"Proyecto: {project.model.name}\n\n"
            "Crea una tarea en el Programador de Tareas de Windows que corre "
            "'vulnforge monitor' en un horario fijo: re-escanea el historial ya capturado, "
            "lo compara contra la ultima corrida (nuevo/corregido/persistente) y, si "
            "configuras un webhook, avisa solo cuando aparece algo NUEVO."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        if sys.platform != "win32":
            warning = QLabel(
                "Esta funcion depende del Programador de Tareas de Windows y no esta "
                "disponible en este sistema operativo."
            )
            warning.setWordWrap(True)
            warning.setStyleSheet("color: #e0a030;")
            layout.addWidget(warning)

        scan_row = QHBoxLayout()
        self.passive_checkbox = QCheckBox("Escaneo pasivo")
        self.passive_checkbox.setChecked(True)
        self.active_checkbox = QCheckBox("Escaneo activo (envia solicitudes de prueba reales)")
        scan_row.addWidget(self.passive_checkbox)
        scan_row.addWidget(self.active_checkbox)
        scan_row.addStretch(1)
        layout.addLayout(scan_row)

        freq_row = QHBoxLayout()
        freq_row.addWidget(QLabel("Frecuencia:"))
        self.frequency_combo = QComboBox()
        self.frequency_combo.addItems(["DAILY", "HOURLY", "WEEKLY"])
        freq_row.addWidget(self.frequency_combo)
        freq_row.addWidget(QLabel("Hora de inicio (HH:MM):"))
        self.start_time_input = QLineEdit("03:00")
        self.start_time_input.setFixedWidth(80)
        freq_row.addWidget(self.start_time_input)
        freq_row.addStretch(1)
        layout.addLayout(freq_row)

        webhook_row = QHBoxLayout()
        self.webhook_input = QLineEdit()
        self.webhook_input.setPlaceholderText("Webhook (opcional) - https://hooks.slack.com/...")
        self.webhook_format_combo = QComboBox()
        self.webhook_format_combo.addItems(["generic", "slack", "discord"])
        webhook_row.addWidget(self.webhook_input)
        webhook_row.addWidget(self.webhook_format_combo)
        layout.addLayout(webhook_row)

        buttons_row = QHBoxLayout()
        self.create_btn = QPushButton("Crear / actualizar tarea programada")
        self.create_btn.clicked.connect(self._create_task)
        self.refresh_btn = QPushButton("Actualizar estado")
        self.refresh_btn.clicked.connect(self._refresh_status)
        self.run_now_btn = QPushButton("Ejecutar ahora")
        self.run_now_btn.clicked.connect(self._run_now)
        self.remove_btn = QPushButton("Eliminar tarea")
        self.remove_btn.clicked.connect(self._remove_task)
        buttons_row.addWidget(self.create_btn)
        buttons_row.addWidget(self.refresh_btn)
        buttons_row.addWidget(self.run_now_btn)
        buttons_row.addWidget(self.remove_btn)
        buttons_row.addStretch(1)
        layout.addLayout(buttons_row)

        if sys.platform != "win32":
            for btn in (self.create_btn, self.refresh_btn, self.run_now_btn, self.remove_btn):
                btn.setEnabled(False)

        self.status_label = QLabel("")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Cerrar")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)

        self._refresh_status()

    def _create_task(self) -> None:
        script_path = scheduler.write_monitor_script(
            self.project_path,
            passive=self.passive_checkbox.isChecked(),
            active=self.active_checkbox.isChecked(),
            webhook=self.webhook_input.text().strip(),
            webhook_format=self.webhook_format_combo.currentText(),
        )
        ok, message = scheduler.create_scheduled_task(
            self.project.model.name, script_path,
            frequency=self.frequency_combo.currentText(), start_time=self.start_time_input.text().strip(),
        )
        self.status_label.setText(message)
        if not ok:
            QMessageBox.warning(self, "No se pudo crear la tarea", message)
        self._refresh_status()

    def _remove_task(self) -> None:
        ok, message = scheduler.remove_scheduled_task(self.project.model.name)
        self.status_label.setText(message)
        if not ok:
            QMessageBox.warning(self, "No se pudo eliminar la tarea", message)
        self._refresh_status()

    def _run_now(self) -> None:
        ok, message = scheduler.run_scheduled_task_now(self.project.model.name)
        self.status_label.setText(message)
        if not ok:
            QMessageBox.warning(self, "No se pudo ejecutar", message)

    def _refresh_status(self) -> None:
        info = scheduler.query_scheduled_task(self.project.model.name)
        if not info.exists:
            self.status_label.setText("No hay ninguna tarea programada para este proyecto todavia.")
            return
        self.status_label.setText(f"Estado: {info.status}  -  Proxima ejecucion: {info.next_run}")
