"""Tabla Campo/Valor de solo lectura, para mostrar resultados
estructurados (certificado TLS, registros DNS, sonda GraphQL,
comparacion de permisos) en vez de un bloque de texto plano.
"""
from __future__ import annotations

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHeaderView, QTableWidget, QTableWidgetItem


def make_kv_table(headers: tuple[str, str] = ("Campo", "Valor")) -> QTableWidget:
    table = QTableWidget(0, 2)
    table.setHorizontalHeaderLabels(list(headers))
    table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
    table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
    table.verticalHeader().setVisible(False)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    return table


def set_kv_rows(table: QTableWidget, rows: list[tuple[str, str, str | None]]) -> None:
    """`rows` es una lista de (campo, valor, color_hex_opcional)."""
    table.setRowCount(len(rows))
    for i, (field, value, color) in enumerate(rows):
        table.setItem(i, 0, QTableWidgetItem(field))
        value_item = QTableWidgetItem(value)
        if color:
            value_item.setForeground(QColor(color))
        table.setItem(i, 1, value_item)
