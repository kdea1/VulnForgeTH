"""Insignia de severidad reutilizable: una fila de pastillas de color
con el nombre y la cantidad, para ver de un vistazo cuantos hallazgos
hay de cada severidad sin tener que leer la tabla fila por fila.
"""
from __future__ import annotations

from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from vulnforge.ui.theme import SEVERITY_COLORS

_SEVERITY_LABELS = {
    "critical": "CRITICA", "high": "ALTA", "medium": "MEDIA",
    "low": "BAJA", "informational": "INFORMATIVA",
}
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]


class SeverityBadgeRow(QWidget):
    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 4)
        layout.setSpacing(8)
        self._labels: dict[str, QLabel] = {}
        for severity in _SEVERITY_ORDER:
            label = QLabel(f"{_SEVERITY_LABELS[severity]}: 0")
            color = SEVERITY_COLORS[severity]
            # "#22" al frente = alpha ~13% en el formato ARGB de 8 digitos
            # que entiende QColor/QSS, para un fondo tenue del mismo color.
            label.setStyleSheet(
                f"background-color: #22{color[1:]}; color: {color}; border: 1px solid {color}; "
                "border-radius: 10px; padding: 3px 10px; font-weight: 600; font-size: 11px;"
            )
            self._labels[severity] = label
            layout.addWidget(label)
        layout.addStretch(1)

    def set_counts(self, counts: dict[str, int]) -> None:
        for severity, label in self._labels.items():
            label.setText(f"{_SEVERITY_LABELS[severity]}: {counts.get(severity, 0)}")
