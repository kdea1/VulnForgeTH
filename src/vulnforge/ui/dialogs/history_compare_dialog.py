"""Dialogo para comparar dos transacciones CUALESQUIERA del HTTP History
(Proxy/Crawler/Repeater/manual) - a diferencia del comparador del
Repeater (ui.dialogs.compare_dialog), que solo compara entre pestanas
del Repeater. Las dos transacciones a comparar ya vienen elegidas
(seleccion en la tabla de HistoryPanel); este dialogo solo muestra el
resultado.
"""
from __future__ import annotations

from PySide6.QtWidgets import QDialog, QLabel, QPlainTextEdit, QVBoxLayout

from vulnforge.core.response_diff import compare_entries


class HistoryCompareDialog(QDialog):
    def __init__(self, transaction_a, transaction_b, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Comparar respuestas: #{transaction_a.id} vs #{transaction_b.id}")
        self.resize(900, 650)

        layout = QVBoxLayout(self)
        self.summary_label = QLabel("")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.diff_view = QPlainTextEdit()
        self.diff_view.setReadOnly(True)
        layout.addWidget(self.diff_view, stretch=1)

        self._run_comparison(transaction_a, transaction_b)

    def _run_comparison(self, transaction_a, transaction_b) -> None:
        diff = compare_entries(transaction_a, transaction_b)

        summary_parts = [
            f"Estado: {diff.status_a} -> {diff.status_b}"
            + (" (CAMBIO)" if diff.status_changed else " (igual)"),
            f"Tamano: {diff.size_a} -> {diff.size_b} bytes ({diff.size_delta:+d})",
            f"Tiempo: {diff.duration_a:.0f} ms -> {diff.duration_b:.0f} ms",
            f"Encabezados distintos: {len(diff.header_diffs)}",
            "Cuerpo: identico" if diff.body_identical else "Cuerpo: con diferencias",
        ]
        self.summary_label.setText(" | ".join(summary_parts))

        lines = [
            f"A: #{transaction_a.id}  {transaction_a.method} {transaction_a.url}",
            f"B: #{transaction_b.id}  {transaction_b.method} {transaction_b.url}",
            "",
        ]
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
