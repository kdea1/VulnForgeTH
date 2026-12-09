"""Grafo visual de cadenas de ataque: dibuja cada `AttackChain` (ver
core.chains.engine) como una fila de nodos conectados por flechas,
terminando en un nodo de impacto. Ningun escaner "profesional"
(Burp/ZAP/Caido) muestra esto como un grafo - lo dejan como una lista
de texto para que el analista arme la relacion mentalmente.

Usa QGraphicsView/QGraphicsScene (viene con PySide6, sin dependencias
nuevas), no QtCharts: esto no son datos numericos, son cajas y
flechas con texto propio.
"""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QPen, QPolygonF
from PySide6.QtCore import QPointF
from PySide6.QtGui import QPainter
from PySide6.QtWidgets import (
    QGraphicsPolygonItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsTextItem,
    QGraphicsView,
)

from vulnforge.core.chains.graph_layout import build_chain_rows
from vulnforge.ui.theme import SEVERITY_COLORS

_NODE_WIDTH = 220
_NODE_HEIGHT = 74
_NODE_GAP = 56
_ROW_GAP = 70
_LEFT_MARGIN = 20
_TOP_MARGIN = 20


def _elide(text: str, max_chars: int) -> str:
    text = (text or "").strip()
    return text if len(text) <= max_chars else text[: max_chars - 1] + "..."


def _add_node(scene: QGraphicsScene, x: float, y: float, title: str, subtitle: str, color: QColor) -> None:
    rect = QGraphicsRectItem(QRectF(x, y, _NODE_WIDTH, _NODE_HEIGHT))
    fill = QColor(color)
    fill.setAlpha(40)
    rect.setBrush(QBrush(fill))
    rect.setPen(QPen(color, 2))
    scene.addItem(rect)

    title_item = QGraphicsTextItem(_elide(title, 42))
    title_item.setDefaultTextColor(QColor("#e4e6ec"))
    font = QFont()
    font.setBold(True)
    font.setPointSize(9)
    title_item.setFont(font)
    title_item.setTextWidth(_NODE_WIDTH - 12)
    title_item.setPos(x + 6, y + 6)
    scene.addItem(title_item)

    subtitle_item = QGraphicsTextItem(_elide(subtitle, 46))
    subtitle_item.setDefaultTextColor(QColor("#a9adc1"))
    sub_font = QFont()
    sub_font.setPointSize(8)
    subtitle_item.setFont(sub_font)
    subtitle_item.setTextWidth(_NODE_WIDTH - 12)
    subtitle_item.setPos(x + 6, y + 38)
    scene.addItem(subtitle_item)


def _add_arrow(scene: QGraphicsScene, x_from: float, x_to: float, y_center: float, color: QColor) -> None:
    pen = QPen(color, 2)
    scene.addLine(x_from, y_center, x_to - 10, y_center, pen)
    head = QPolygonF([
        QPointF(x_to - 10, y_center - 6),
        QPointF(x_to, y_center),
        QPointF(x_to - 10, y_center + 6),
    ])
    arrow_head = QGraphicsPolygonItem(head)
    arrow_head.setBrush(QBrush(color))
    arrow_head.setPen(QPen(color))
    scene.addItem(arrow_head)


def build_chain_graph_scene(chains: list) -> QGraphicsScene:
    """`chains` es una lista de `core.chains.engine.AttackChain`; el
    armado de filas/nodos en si (sin Qt) vive en core.chains.graph_layout,
    para poder probarlo sin una QApplication. Aca solo se traduce cada
    fila a QGraphicsItem: un nodo por hallazgo + un nodo de impacto,
    conectados con flechas, apilados de arriba a abajo."""
    scene = QGraphicsScene()
    y = _TOP_MARGIN
    max_x = _LEFT_MARGIN + _NODE_WIDTH

    for row in build_chain_rows(chains):
        row_color = QColor(SEVERITY_COLORS.get(row.severity, "#a855f7"))

        header = QGraphicsTextItem(_elide(row.header, 90))
        header.setDefaultTextColor(row_color)
        header_font = QFont()
        header_font.setBold(True)
        header_font.setPointSize(10)
        header.setFont(header_font)
        header.setPos(_LEFT_MARGIN, y)
        scene.addItem(header)
        y += 30

        x = _LEFT_MARGIN
        row_y = y

        for i, node in enumerate(row.nodes):
            node_color = row_color if node.is_impact else QColor(SEVERITY_COLORS.get(node.severity, "#38bdf8"))
            _add_node(scene, x, row_y, node.title, node.subtitle, node_color)
            if i < len(row.nodes) - 1:
                _add_arrow(scene, x + _NODE_WIDTH, x + _NODE_WIDTH + _NODE_GAP, row_y + _NODE_HEIGHT / 2, row_color)
            x += _NODE_WIDTH + _NODE_GAP

        max_x = max(max_x, x - _NODE_GAP)
        y = row_y + _NODE_HEIGHT + _ROW_GAP

    scene.setSceneRect(0, 0, max_x + _LEFT_MARGIN, max(y, _TOP_MARGIN + _NODE_HEIGHT))
    return scene


class AttackChainGraphView(QGraphicsView):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setBackgroundBrush(QBrush(QColor("transparent")))
        self.setMinimumHeight(220)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.set_chains([])

    def set_chains(self, chains: list) -> None:
        scene = build_chain_graph_scene(chains)
        self.setScene(scene)
