"""Tarjeta reutilizable (QFrame#Card, ver ui/theme.py: borde, fondo
propio, radio) con un titulo de seccion adentro - para agrupar
visualmente un bloque de controles en vez de dejarlo flotando sobre el
fondo de la pagina. Usada en Dashboard, Recon, Proxy y Crawler.
"""
from __future__ import annotations

from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout


def make_card(title: str) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("Card")
    inner = QVBoxLayout(frame)
    inner.setContentsMargins(14, 12, 14, 12)
    label = QLabel(title)
    label.setObjectName("SectionTitle")
    inner.addWidget(label)
    return frame, inner
