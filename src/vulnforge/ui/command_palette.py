"""Paleta de comandos (Ctrl+K): un buscador para saltar a cualquier panel
o ejecutar una accion sin el mouse.

Flechas para moverse, Enter para ejecutar, Esc (o un clic afuera) para
cerrar. El orden de los resultados lo decide `core.fuzzy.rank`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from PySide6.QtCore import QEvent, QMargins, QObject, Qt, QTimer
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.fuzzy import rank

_ITEM_MARGINS = QMargins(0, 6, 0, 6)


@dataclass
class Command:
    title: str
    hint: str
    action: Callable[[], None]


class CommandPalette(QDialog):
    def __init__(self, commands_provider: Callable[[], list[Command]], parent: QWidget):
        super().__init__(parent)
        # Popup: se cierra solo si se hace clic fuera de la paleta.
        self.setWindowFlags(Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self._commands_provider = commands_provider
        self._commands: list[Command] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        frame = QFrame()
        frame.setObjectName("Palette")
        outer.addWidget(frame)

        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 12, 12, 10)
        self.input = QLineEdit()
        self.input.setObjectName("PaletteInput")
        self.input.setPlaceholderText("Escribe un panel o una accion...  (ej: proxy, informe, escanear)")
        self.input.textChanged.connect(self._refilter)
        self.input.installEventFilter(self)
        layout.addWidget(self.input)

        self.list = QListWidget()
        self.list.setObjectName("PaletteList")
        self.list.itemActivated.connect(self._run_item)
        self.list.itemClicked.connect(self._run_item)
        layout.addWidget(self.list)

        footer = QLabel("↑ ↓ moverse   ·   Enter ejecutar   ·   Esc cerrar")
        footer.setObjectName("PaletteFooter")
        layout.addWidget(footer)

        self.resize(620, 420)

    # ------------------------------------------------------------------
    def open_palette(self) -> None:
        self._commands = self._commands_provider()
        parent = self.parentWidget()
        if parent is not None:
            top_left = parent.mapToGlobal(parent.rect().topLeft())
            self.move(top_left.x() + (parent.width() - self.width()) // 2, top_left.y() + int(parent.height() * 0.12))
        self.input.clear()
        self._refilter("")
        self.show()
        self.raise_()
        self.activateWindow()
        self.input.setFocus()

    def visible_titles(self) -> list[str]:
        return [self.list.item(i).data(Qt.ItemDataRole.UserRole).title for i in range(self.list.count())]

    def _refilter(self, text: str) -> None:
        self.list.clear()
        # Manda el titulo; la ayuda (ej. "Vulnerabilidades") solo suma
        # resultados que no coincidieron por titulo, al final.
        by_title = rank(text, self._commands, key=lambda c: c.title)
        by_hint = [c for c in rank(text, self._commands, key=lambda c: c.hint) if c not in by_title]
        for command in by_title + by_hint:
            item = QListWidgetItem(self.list)
            item.setData(Qt.ItemDataRole.UserRole, command)
            label = QLabel(
                f"<span style='color:#e4e6ec;'>{command.title}</span>"
                f"&nbsp;&nbsp;<span style='color:#7a8099; font-size:11px;'>{command.hint}</span>"
            )
            label.setObjectName("PaletteItem")
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            item.setSizeHint(label.sizeHint().grownBy(_ITEM_MARGINS))
            self.list.setItemWidget(item, label)
        if self.list.count():
            self.list.setCurrentRow(0)

    def run_current(self) -> None:
        item = self.list.currentItem()
        if item is not None:
            self._run_item(item)

    def _run_item(self, item: QListWidgetItem) -> None:
        command: Command = item.data(Qt.ItemDataRole.UserRole)
        self.hide()
        # Se ejecuta despues de cerrar, para que la accion (que puede abrir
        # un dialogo o cambiar de panel) no compita con el popup.
        QTimer.singleShot(0, command.action)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 - metodo de Qt
        if watched is self.input and event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if key in (Qt.Key.Key_Down, Qt.Key.Key_Up) and self.list.count():
                step = 1 if key == Qt.Key.Key_Down else -1
                self.list.setCurrentRow((self.list.currentRow() + step) % self.list.count())
                return True
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self.run_current()
                return True
            if key == Qt.Key.Key_Escape:
                self.hide()
                return True
        return super().eventFilter(watched, event)

