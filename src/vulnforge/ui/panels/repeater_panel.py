"""Panel Repeater: multiples pestanas de solicitud/respuesta, cada una
con su propio historial de envios, mas un comparador de respuestas que
puede cruzar resultados de cualquier pestana (Fase 3).
"""
from __future__ import annotations

import itertools
from typing import Callable

from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.project_manager import OpenProject
from vulnforge.core.repeater_history import RepeaterEntry, RepeaterHistoryStore
from vulnforge.ui.dialogs.compare_dialog import CompareResponsesDialog
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.repeater_tab import RepeaterRequestTab

_tab_counter = itertools.count(1)


class RepeaterPanel(QWidget):
    def __init__(self, on_transaction_saved: Callable[[], None]):
        super().__init__()
        self.on_transaction_saved = on_transaction_saved
        self.project: OpenProject | None = None
        self.history_store = RepeaterHistoryStore()

        layout = QVBoxLayout(self)
        title = QLabel("Repeater")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel(
            "Abre un proyecto con al menos una regla de alcance ALLOW para usar el Repeater."
        )
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        toolbar_card, toolbar_layout = _card("Controles")
        toolbar = QHBoxLayout()
        new_tab_btn = QPushButton("+ Nueva pestana")
        new_tab_btn.clicked.connect(lambda: self._add_tab())
        duplicate_btn = QPushButton("Duplicar pestana actual")
        duplicate_btn.clicked.connect(self._duplicate_current_tab)
        compare_btn = QPushButton("Comparar respuestas")
        compare_btn.clicked.connect(self._open_compare_dialog)
        toolbar.addWidget(new_tab_btn)
        toolbar.addWidget(duplicate_btn)
        toolbar.addStretch(1)
        toolbar.addWidget(compare_btn)
        toolbar_layout.addLayout(toolbar)
        layout.addWidget(toolbar_card)

        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self._close_tab)
        layout.addWidget(self.tabs, stretch=1)

        self._add_tab()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        for index in range(self.tabs.count()):
            self.tabs.widget(index).set_project(project)
        self.no_project_label.setVisible(project is None)

    def _add_tab(self, source_tab: RepeaterRequestTab | None = None) -> RepeaterRequestTab:
        label = f"Request {next(_tab_counter)}"
        tab = RepeaterRequestTab(
            tab_label=label,
            history_store=self.history_store,
            on_entry_added=self._on_entry_added,
            on_transaction_saved=self.on_transaction_saved,
        )
        tab.set_project(self.project)
        if source_tab is not None:
            tab.load_request(
                source_tab.request_editor.method_combo.currentText(),
                source_tab.request_editor.url_input.text(),
                source_tab.request_editor.headers_dict(),
                source_tab.request_editor.body_edit.toPlainText(),
            )
        index = self.tabs.addTab(tab, label)
        self.tabs.setCurrentIndex(index)
        return tab

    def _duplicate_current_tab(self) -> None:
        current = self.tabs.currentWidget()
        if current is None:
            return
        self._add_tab(source_tab=current)

    def _close_tab(self, index: int) -> None:
        if self.tabs.count() <= 1:
            QMessageBox.information(
                self, "No se puede cerrar", "Debe quedar al menos una pestana abierta."
            )
            return
        widget = self.tabs.widget(index)
        self.tabs.removeTab(index)
        widget.deleteLater()

    def _on_entry_added(self, entry: RepeaterEntry) -> None:
        # Punto de extension para refrescar contadores globales si hiciera
        # falta; por ahora el comparador lee el historial directamente al
        # abrirse, asi que no se necesita mas que mantener el store al dia
        # (ya lo hace RepeaterRequestTab al llamar history_store.add).
        pass

    def _open_compare_dialog(self) -> None:
        if len(self.history_store.list()) < 1:
            QMessageBox.information(
                self, "Sin historial", "Envia al menos dos solicitudes para poder compararlas."
            )
            return
        dialog = CompareResponsesDialog(self.history_store, parent=self)
        dialog.exec()
