"""Dialogo para comparar dos respuestas guardadas en el historial del
Repeater (de la misma pestana o de pestanas distintas).
"""
from __future__ import annotations

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from vulnforge.core.repeater_history import RepeaterHistoryStore
from vulnforge.core.response_diff import compare_entries


class CompareResponsesDialog(QDialog):
    def __init__(self, history_store: RepeaterHistoryStore, parent=None):
        super().__init__(parent)
        self.history_store = history_store
        self.setWindowTitle("Comparar respuestas")
        self.resize(900, 650)

        layout = QVBoxLayout(self)

        picker_row = QHBoxLayout()
        self.combo_a = QComboBox()
        self.combo_b = QComboBox()
        compare_btn = QPushButton("Comparar")
        compare_btn.clicked.connect(self._run_comparison)
        picker_row.addWidget(QLabel("Respuesta A:"))
        picker_row.addWidget(self.combo_a, stretch=1)
        picker_row.addWidget(QLabel("Respuesta B:"))
        picker_row.addWidget(self.combo_b, stretch=1)
        picker_row.addWidget(compare_btn)
        layout.addLayout(picker_row)

        self.summary_label = QLabel("Selecciona dos respuestas y pulsa Comparar.")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.diff_view = QPlainTextEdit()
        self.diff_view.setReadOnly(True)
        layout.addWidget(self.diff_view, stretch=1)

        self._populate_combos()

    def _populate_combos(self) -> None:
        self.combo_a.clear()
        self.combo_b.clear()
        for entry in self.history_store.list():
            self.combo_a.addItem(entry.label, entry.id)
            self.combo_b.addItem(entry.label, entry.id)
        if self.combo_b.count() > 1:
            self.combo_b.setCurrentIndex(self.combo_b.count() - 1)

    def _run_comparison(self) -> None:
        id_a = self.combo_a.currentData()
        id_b = self.combo_b.currentData()
        if id_a is None or id_b is None:
            self.summary_label.setText("No hay suficientes respuestas guardadas para comparar.")
            return
        entry_a = self.history_store.get(id_a)
        entry_b = self.history_store.get(id_b)
        if entry_a is None or entry_b is None:
            self.summary_label.setText("Una de las respuestas seleccionadas ya no existe.")
            return

        diff = compare_entries(entry_a, entry_b)

        summary_parts = [
            f"Estado: {diff.status_a} -> {diff.status_b}"
            + (" (CAMBIO)" if diff.status_changed else " (igual)"),
            f"Tamano: {diff.size_a} -> {diff.size_b} bytes ({diff.size_delta:+d})",
            f"Tiempo: {diff.duration_a:.0f} ms -> {diff.duration_b:.0f} ms",
            f"Encabezados distintos: {len(diff.header_diffs)}",
            "Cuerpo: identico" if diff.body_identical else "Cuerpo: con diferencias",
        ]
        self.summary_label.setText(" | ".join(summary_parts))

        lines = []
        if diff.header_diffs:
            lines.append("=== Diferencias de encabezados ===")
            for h in diff.header_diffs:
                lines.append(f"  {h.key}:")
                lines.append(f"    A: {h.value_a!r}")
                lines.append(f"    B: {h.value_b!r}")
            lines.append("")

        if diff.body_identical:
            lines.append("El cuerpo de ambas respuestas es identico.")
        else:
            lines.append("=== Diferencias en el cuerpo (diff unificado) ===")
            lines.extend(diff.body_unified_diff or ["(cuerpos vacios o solo difieren en metadata)"])

        self.diff_view.setPlainText("\n".join(lines))
