"""Panel Proyectos: crear/abrir proyectos y gestionar reglas de alcance."""
from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.licensing.store import is_pro_unlocked
from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import OpenProject, ProjectManager
from vulnforge.ui.dialogs.monitoring_dialog import MonitoringDialog


class ProjectsPanel(QWidget):
    def __init__(
        self,
        project_manager: ProjectManager,
        on_project_opened: Callable[[OpenProject], None],
        on_open_wizard: Callable[[], None] | None = None,
    ):
        super().__init__()
        self.project_manager = project_manager
        self.on_project_opened = on_project_opened
        self.current_project: OpenProject | None = None

        layout = QVBoxLayout(self)
        title = QLabel("Proyectos")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        if on_open_wizard is not None:
            wizard_row = QHBoxLayout()
            wizard_btn = QPushButton("Crear proyecto con el asistente (recomendado)")
            wizard_btn.clicked.connect(on_open_wizard)
            wizard_row.addWidget(wizard_btn)
            wizard_row.addWidget(QLabel("o crealo a mano:"))
            wizard_row.addStretch(1)
            layout.addLayout(wizard_row)

        # --- Crear proyecto ---
        create_row = QHBoxLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("Nombre del proyecto")
        self.lab_checkbox = QCheckBox("Laboratorio local (permite IPs privadas/loopback)")
        create_btn = QPushButton("Crear proyecto")
        create_btn.clicked.connect(self._create_project)
        create_row.addWidget(self.name_input)
        create_row.addWidget(self.lab_checkbox)
        create_row.addWidget(create_btn)
        layout.addLayout(create_row)

        # --- Lista de proyectos existentes ---
        list_label = QLabel("Proyectos existentes")
        list_label.setObjectName("SectionTitle")
        layout.addWidget(list_label)
        self.projects_list = QListWidget()
        self.projects_list.itemDoubleClicked.connect(self._open_selected)
        layout.addWidget(self.projects_list)

        open_btn = QPushButton("Abrir proyecto seleccionado")
        open_btn.clicked.connect(self._open_selected)
        open_row = QHBoxLayout()
        open_row.addWidget(open_btn)
        open_row.addStretch(1)
        layout.addLayout(open_row)

        # --- Modo laboratorio del proyecto activo ---
        lab_mode_row = QHBoxLayout()
        self.active_project_label = QLabel("Ningun proyecto activo.")
        self.active_project_label.setStyleSheet("color: #a9adc1;")
        self.lab_mode_checkbox = QCheckBox(
            "Este proyecto permite objetivos privados/loopback (laboratorio local)"
        )
        self.lab_mode_checkbox.toggled.connect(self._on_lab_mode_toggled)
        lab_mode_row.addWidget(self.active_project_label)
        lab_mode_row.addWidget(self.lab_mode_checkbox)
        self.monitoring_btn = QPushButton("Monitoreo continuo...")
        self.monitoring_btn.setEnabled(False)
        self.monitoring_btn.clicked.connect(self._open_monitoring_dialog)
        lab_mode_row.addWidget(self.monitoring_btn)
        lab_mode_row.addStretch(1)
        layout.addLayout(lab_mode_row)

        # --- Gestion de alcance ---
        scope_label = QLabel("Reglas de alcance del proyecto activo")
        scope_label.setObjectName("SectionTitle")
        layout.addWidget(scope_label)

        scope_row = QHBoxLayout()
        self.scope_type_combo = QComboBox()
        self.scope_type_combo.addItems([t.value for t in ScopeRuleType])
        self.scope_host_input = QLineEdit()
        self.scope_host_input.setPlaceholderText("patron de host, ej: *.objetivo-autorizado.test")
        self.scope_path_input = QLineEdit()
        self.scope_path_input.setPlaceholderText("prefijo de ruta (opcional)")
        add_scope_btn = QPushButton("Agregar regla")
        add_scope_btn.clicked.connect(self._add_scope_rule)
        scope_row.addWidget(self.scope_type_combo)
        scope_row.addWidget(self.scope_host_input)
        scope_row.addWidget(self.scope_path_input)
        scope_row.addWidget(add_scope_btn)
        layout.addLayout(scope_row)

        self.scope_table = QTableWidget(0, 3)
        self.scope_table.setHorizontalHeaderLabels(["Tipo", "Host", "Ruta"])
        layout.addWidget(self.scope_table)

        self.refresh_projects_list()
        self._refresh_lab_mode_display()

    def refresh_projects_list(self) -> None:
        self.projects_list.clear()
        for summary in self.project_manager.list_projects():
            item = QListWidgetItem(summary.display_name)
            item.setData(1, str(summary.path))
            self.projects_list.addItem(item)

    def _create_project(self) -> None:
        name = self.name_input.text().strip()
        if not name:
            QMessageBox.warning(self, "Nombre requerido", "Ingresa un nombre de proyecto.")
            return
        try:
            project = self.project_manager.create_project(
                name, allow_private_targets=self.lab_checkbox.isChecked()
            )
        except FileExistsError as exc:
            QMessageBox.warning(self, "Proyecto existente", str(exc))
            return
        self.name_input.clear()
        self.refresh_projects_list()
        self._activate_project(project)

    def _open_selected(self) -> None:
        item = self.projects_list.currentItem()
        if item is None:
            return
        path = item.data(1)
        from pathlib import Path

        project = self.project_manager.open_project(Path(path))
        self._activate_project(project)

    def _activate_project(self, project: OpenProject) -> None:
        self.current_project = project
        self._refresh_scope_table()
        self._refresh_lab_mode_display()
        self.on_project_opened(project)

    def _refresh_lab_mode_display(self) -> None:
        if self.current_project is None:
            self.active_project_label.setText("Ningun proyecto activo.")
            self.lab_mode_checkbox.setEnabled(False)
            self.monitoring_btn.setEnabled(False)
            return
        self.active_project_label.setText(f"Proyecto activo: {self.current_project.model.name}")
        self.lab_mode_checkbox.setEnabled(True)
        self.lab_mode_checkbox.blockSignals(True)
        self.lab_mode_checkbox.setChecked(self.current_project.model.allow_private_targets)
        self.lab_mode_checkbox.blockSignals(False)
        self.refresh_license_state()

    def refresh_license_state(self) -> None:
        unlocked = is_pro_unlocked()
        self.monitoring_btn.setEnabled(self.current_project is not None and unlocked)
        if unlocked:
            self.monitoring_btn.setToolTip("")
        else:
            self.monitoring_btn.setToolTip(
                "Funcion Pro: activa una licencia (boton 'Pro' arriba a la izquierda) para "
                "desbloquear el monitoreo continuo."
            )

    def _on_lab_mode_toggled(self, checked: bool) -> None:
        if self.current_project is None:
            return
        self.current_project.set_allow_private_targets(checked)

    def _open_monitoring_dialog(self) -> None:
        if self.current_project is None:
            return
        if not is_pro_unlocked():
            QMessageBox.information(
                self, "Funcion Pro",
                "El monitoreo continuo requiere una licencia Pro activa. "
                "Activala con el boton 'Pro' arriba a la izquierda.",
            )
            return
        dialog = MonitoringDialog(self.current_project, parent=self)
        dialog.exec()

    def _add_scope_rule(self) -> None:
        if self.current_project is None:
            QMessageBox.warning(self, "Sin proyecto", "Abre o crea un proyecto primero.")
            return
        host = self.scope_host_input.text().strip()
        if not host:
            return
        rule_type = ScopeRuleType(self.scope_type_combo.currentText())
        self.current_project.add_scope_rule(
            host_pattern=host,
            rule_type=rule_type,
            path_prefix=self.scope_path_input.text().strip(),
        )
        self.scope_host_input.clear()
        self.scope_path_input.clear()
        self._refresh_scope_table()

    def _refresh_scope_table(self) -> None:
        self.scope_table.setRowCount(0)
        if self.current_project is None:
            return
        for rule in self.current_project.list_scope_rules():
            row = self.scope_table.rowCount()
            self.scope_table.insertRow(row)
            self.scope_table.setItem(row, 0, QTableWidgetItem(rule.rule_type.value))
            self.scope_table.setItem(row, 1, QTableWidgetItem(rule.host_pattern))
            self.scope_table.setItem(row, 2, QTableWidgetItem(rule.path_prefix))
