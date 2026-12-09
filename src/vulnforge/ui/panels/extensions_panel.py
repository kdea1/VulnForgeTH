"""Panel Extensiones: reglas personalizadas (seccion 11 original).

Una regla personalizada es un dato (nombre, patron, severidad...), no
codigo: nunca se ejecuta nada que el usuario escriba, solo se evalua
contra encabezados/cuerpo ya descargados. Ver
core.extensions.rule_spec para el esquema completo.
"""
from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.extensions.rule_spec import MATCH_TYPES, CustomRuleError, validate_custom_rule_data
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.project_manager import OpenProject


class ExtensionsPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None

        layout = QVBoxLayout(self)
        title = QLabel("Extensiones (reglas personalizadas)")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel("Abre un proyecto para definir reglas personalizadas.")
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        form_row1 = QHBoxLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("Nombre de la regla")
        self.match_type_combo = QComboBox()
        self.match_type_combo.addItems(MATCH_TYPES)
        self.match_target_input = QLineEdit()
        self.match_target_input.setPlaceholderText("Nombre del encabezado (si aplica)")
        self.pattern_input = QLineEdit()
        self.pattern_input.setPlaceholderText("Expresion regular (para *_regex)")
        form_row1.addWidget(self.name_input)
        form_row1.addWidget(self.match_type_combo)
        form_row1.addWidget(self.match_target_input)
        form_row1.addWidget(self.pattern_input)
        layout.addLayout(form_row1)

        form_row2 = QHBoxLayout()
        self.severity_combo = QComboBox()
        self.severity_combo.addItems([s.value for s in Severity])
        self.confidence_combo = QComboBox()
        self.confidence_combo.addItems([c.value for c in ConfidenceLevel])
        self.category_input = QLineEdit("custom")
        add_btn = QPushButton("Agregar regla")
        add_btn.clicked.connect(self._add_rule)
        form_row2.addWidget(QLabel("Severidad:"))
        form_row2.addWidget(self.severity_combo)
        form_row2.addWidget(QLabel("Confianza:"))
        form_row2.addWidget(self.confidence_combo)
        form_row2.addWidget(QLabel("Categoria:"))
        form_row2.addWidget(self.category_input)
        form_row2.addWidget(add_btn)
        layout.addLayout(form_row2)

        self.description_input = QPlainTextEdit()
        self.description_input.setPlaceholderText("Descripcion del problema que detecta esta regla...")
        self.description_input.setMaximumHeight(60)
        self.recommendation_input = QPlainTextEdit()
        self.recommendation_input.setPlaceholderText("Recomendacion de correccion...")
        self.recommendation_input.setMaximumHeight(60)
        text_row = QHBoxLayout()
        text_row.addWidget(self.description_input)
        text_row.addWidget(self.recommendation_input)
        layout.addLayout(text_row)

        io_row = QHBoxLayout()
        import_btn = QPushButton("Importar reglas (.json)")
        import_btn.clicked.connect(self._import_rules)
        export_btn = QPushButton("Exportar reglas (.json)")
        export_btn.clicked.connect(self._export_rules)
        self.scan_btn = QPushButton("Escanear HTTP History con estas reglas")
        self.scan_btn.clicked.connect(self._run_scan)
        io_row.addWidget(import_btn)
        io_row.addWidget(export_btn)
        io_row.addWidget(self.scan_btn)
        io_row.addStretch(1)
        layout.addLayout(io_row)

        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #a9adc1;")
        layout.addWidget(self.status_label)

        self.rules_table = QTableWidget(0, 6)
        self.rules_table.setHorizontalHeaderLabels(
            ["Activa", "Nombre", "Tipo", "Objetivo/Patron", "Severidad", "Confianza"]
        )
        layout.addWidget(self.rules_table, stretch=1)

        delete_row = QHBoxLayout()
        delete_btn = QPushButton("Eliminar regla seleccionada")
        delete_btn.clicked.connect(self._delete_selected_rule)
        toggle_btn = QPushButton("Activar/Desactivar seleccionada")
        toggle_btn.clicked.connect(self._toggle_selected_rule)
        delete_row.addWidget(toggle_btn)
        delete_row.addWidget(delete_btn)
        delete_row.addStretch(1)
        layout.addLayout(delete_row)

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self._update_enabled_state()
        self._refresh_rules_table()

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.scan_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    def _collect_form_data(self) -> dict:
        return {
            "name": self.name_input.text().strip(),
            "category": self.category_input.text().strip() or "custom",
            "severity": self.severity_combo.currentText(),
            "confidence": self.confidence_combo.currentText(),
            "match_type": self.match_type_combo.currentText(),
            "match_target": self.match_target_input.text().strip(),
            "pattern": self.pattern_input.text(),
            "description": self.description_input.toPlainText(),
            "recommendation": self.recommendation_input.toPlainText(),
            "enabled": True,
        }

    def _add_rule(self) -> None:
        if self.project is None:
            return
        try:
            spec = validate_custom_rule_data(self._collect_form_data())
        except CustomRuleError as exc:
            QMessageBox.warning(self, "Regla invalida", str(exc))
            return
        self.project.add_custom_rule(spec)
        self.name_input.clear()
        self.match_target_input.clear()
        self.pattern_input.clear()
        self.description_input.clear()
        self.recommendation_input.clear()
        self._refresh_rules_table()

    def _refresh_rules_table(self) -> None:
        self.rules_table.setRowCount(0)
        if self.project is None:
            return
        for rule in self.project.list_custom_rules():
            row = self.rules_table.rowCount()
            self.rules_table.insertRow(row)
            self.rules_table.setItem(row, 0, QTableWidgetItem("Si" if rule.enabled else "No"))
            self.rules_table.setItem(row, 1, QTableWidgetItem(rule.name))
            self.rules_table.setItem(row, 2, QTableWidgetItem(rule.match_type))
            target = rule.match_target or rule.pattern
            self.rules_table.setItem(row, 3, QTableWidgetItem(target))
            self.rules_table.setItem(row, 4, QTableWidgetItem(rule.severity.value))
            self.rules_table.setItem(row, 5, QTableWidgetItem(rule.confidence.value))

    def _selected_rule(self):
        row = self.rules_table.currentRow()
        if self.project is None or row < 0:
            return None
        rules = self.project.list_custom_rules()
        return rules[row] if row < len(rules) else None

    def _delete_selected_rule(self) -> None:
        rule = self._selected_rule()
        if rule is None or self.project is None:
            return
        self.project.delete_custom_rule(rule.id)
        self._refresh_rules_table()

    def _toggle_selected_rule(self) -> None:
        rule = self._selected_rule()
        if rule is None or self.project is None:
            return
        self.project.set_custom_rule_enabled(rule.id, not rule.enabled)
        self._refresh_rules_table()

    # --- Importar/exportar ------------------------------------------------
    def _export_rules(self) -> None:
        if self.project is None:
            return
        rules = self.project.list_custom_rules()
        data = [
            {
                "name": r.name, "category": r.category, "severity": r.severity.value,
                "confidence": r.confidence.value, "match_type": r.match_type,
                "match_target": r.match_target, "pattern": r.pattern,
                "description": r.description, "recommendation": r.recommendation,
                "enabled": r.enabled,
            }
            for r in rules
        ]
        path_str, _ = QFileDialog.getSaveFileName(self, "Exportar reglas", "reglas.json", "JSON (*.json)")
        if not path_str:
            return
        Path(path_str).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        self.status_label.setText(f"{len(data)} regla(s) exportada(s) a {path_str}")

    def _import_rules(self) -> None:
        if self.project is None:
            return
        path_str, _ = QFileDialog.getOpenFileName(self, "Importar reglas", "", "JSON (*.json)")
        if not path_str:
            return
        try:
            raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Archivo invalido", str(exc))
            return
        if not isinstance(raw, list):
            QMessageBox.warning(self, "Archivo invalido", "Se esperaba una lista de reglas en el JSON.")
            return

        imported, errors = 0, []
        for item in raw:
            try:
                spec = validate_custom_rule_data(item)
                self.project.add_custom_rule(spec)
                imported += 1
            except CustomRuleError as exc:
                errors.append(str(exc))

        self._refresh_rules_table()
        message = f"{imported} regla(s) importada(s)."
        if errors:
            message += f" {len(errors)} rechazada(s): {errors[0]}"
        self.status_label.setText(message)

    # --- Escaneo -----------------------------------------------------
    def _run_scan(self) -> None:
        if self.project is None:
            return
        total = self.project.scan_history_custom_rules()
        self.status_label.setText(f"Escaneo completo: {total} hallazgo(s) de reglas personalizadas guardado(s).")
