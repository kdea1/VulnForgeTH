"""Asistente de primer proyecto: 3 pasos (nombre, objetivo autorizado,
modo laboratorio) en vez de mandar al usuario a armarlo a mano en el
panel Proyectos. La logica (normalizar el host, reglas, deteccion de
objetivo local) vive en `core.project_setup` y tiene pruebas propias.
"""
from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.project_manager import OpenProject, ProjectManager
from vulnforge.core.project_setup import (
    InvalidTarget,
    ProjectPlan,
    build_plan,
    create_project_from_plan,
    looks_like_local_target,
    normalize_target,
)
from vulnforge.ui.icons import logo_pixmap

_STEPS = ["1  Nombre", "2  Objetivo autorizado", "3  Modo y confirmacion"]


class FirstProjectWizard(QDialog):
    def __init__(self, project_manager: ProjectManager, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Nuevo proyecto - VulnForgeTH")
        self.setObjectName("Wizard")
        self.setModal(True)
        self.resize(640, 470)
        self.project_manager = project_manager
        self.created_project: OpenProject | None = None
        self._lab_suggested_for: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)

        header = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(logo_pixmap(46))
        header.addWidget(logo)
        texts = QVBoxLayout()
        title = QLabel("Crea tu proyecto de auditoria")
        title.setObjectName("WizardTitle")
        subtitle = QLabel("Tres pasos y queda listo para usar Proxy, Repeater, Crawler y los escaneres.")
        subtitle.setObjectName("CardCaption")
        texts.addWidget(title)
        texts.addWidget(subtitle)
        header.addLayout(texts, stretch=1)
        layout.addLayout(header)

        steps_row = QHBoxLayout()
        self.step_labels: list[QLabel] = []
        for text in _STEPS:
            label = QLabel(text)
            label.setObjectName("WizardStep")
            steps_row.addWidget(label)
            self.step_labels.append(label)
        steps_row.addStretch(1)
        layout.addLayout(steps_row)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._page_name())
        self.pages.addWidget(self._page_target())
        self.pages.addWidget(self._page_confirm())
        layout.addWidget(self.pages, stretch=1)

        self.error_label = QLabel("")
        self.error_label.setObjectName("WizardError")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QHBoxLayout()
        self.cancel_btn = QPushButton("Cancelar")
        self.cancel_btn.setObjectName("SecondaryButton")
        self.cancel_btn.clicked.connect(self.reject)
        self.back_btn = QPushButton("Atras")
        self.back_btn.setObjectName("SecondaryButton")
        self.back_btn.clicked.connect(self._back)
        self.next_btn = QPushButton("Siguiente")
        self.next_btn.clicked.connect(self._next)
        buttons.addWidget(self.cancel_btn)
        buttons.addStretch(1)
        buttons.addWidget(self.back_btn)
        buttons.addWidget(self.next_btn)
        layout.addLayout(buttons)

        self._go_to(0)

    # --- Paginas ---------------------------------------------------------
    def _card(self) -> tuple[QFrame, QVBoxLayout]:
        frame = QFrame()
        frame.setObjectName("Card")
        inner = QVBoxLayout(frame)
        inner.setContentsMargins(18, 16, 18, 16)
        inner.setSpacing(8)
        return frame, inner

    def _page_name(self) -> QWidget:
        frame, inner = self._card()
        inner.addWidget(self._section("Como se llama la auditoria?"))
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("Ej: Tienda Online - auditoria Q4")
        self.name_input.returnPressed.connect(self._next)
        inner.addWidget(self.name_input)
        inner.addWidget(self._hint("Es solo para identificarla; se guarda como un archivo .vfproj en tu carpeta de proyectos."))
        inner.addStretch(1)
        return frame

    def _page_target(self) -> QWidget:
        frame, inner = self._card()
        inner.addWidget(self._section("Que sitio o aplicacion vas a probar?"))
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Pega la URL o escribe el host: https://app.ejemplo.com o 192.168.1.10")
        self.target_input.textChanged.connect(self._update_target_preview)
        self.target_input.returnPressed.connect(self._next)
        inner.addWidget(self.target_input)
        self.subdomains_checkbox = QCheckBox("Incluir tambien sus subdominios (*.dominio)")
        self.subdomains_checkbox.toggled.connect(self._update_target_preview)
        inner.addWidget(self.subdomains_checkbox)
        self.target_preview = QLabel("")
        self.target_preview.setObjectName("CardCaption")
        self.target_preview.setWordWrap(True)
        inner.addWidget(self.target_preview)
        inner.addWidget(self._hint(
            "Solo lo que pongas aca queda dentro del alcance: cualquier otro host se bloquea, "
            "por diseno, en todos los modulos."
        ))
        inner.addStretch(1)
        return frame

    def _page_confirm(self) -> QWidget:
        frame, inner = self._card()
        inner.addWidget(self._section("Ultimo paso"))
        self.lab_checkbox = QCheckBox("Es un laboratorio local (permite localhost e IPs privadas)")
        self.lab_checkbox.toggled.connect(self._refresh_summary)
        inner.addWidget(self.lab_checkbox)
        self.lab_hint = self._hint("")
        inner.addWidget(self.lab_hint)
        self.authorization_checkbox = QCheckBox(
            "Confirmo que tengo autorizacion por escrito para probar este objetivo"
        )
        self.authorization_checkbox.toggled.connect(lambda _c: self._update_buttons())
        inner.addWidget(self.authorization_checkbox)
        self.summary_label = QLabel("")
        self.summary_label.setObjectName("WizardSummary")
        self.summary_label.setWordWrap(True)
        inner.addWidget(self.summary_label)
        inner.addStretch(1)
        return frame

    @staticmethod
    def _section(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("SectionTitle")
        return label

    @staticmethod
    def _hint(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("CardCaption")
        label.setWordWrap(True)
        return label

    # --- Navegacion ----------------------------------------------------
    def _go_to(self, index: int) -> None:
        self.pages.setCurrentIndex(index)
        for i, label in enumerate(self.step_labels):
            label.setProperty("state", "current" if i == index else ("done" if i < index else "todo"))
            label.style().unpolish(label)
            label.style().polish(label)
        self.error_label.setText("")
        if index == 2:
            self._prepare_confirm_page()
        self._update_buttons()
        focus = {0: getattr(self, "name_input", None), 1: getattr(self, "target_input", None)}.get(index)
        if focus is not None:
            focus.setFocus()

    def _update_buttons(self) -> None:
        index = self.pages.currentIndex()
        self.back_btn.setEnabled(index > 0)
        if index == 2:
            self.next_btn.setText("Crear proyecto")
            self.next_btn.setEnabled(self.authorization_checkbox.isChecked())
        else:
            self.next_btn.setText("Siguiente")
            self.next_btn.setEnabled(True)

    def _back(self) -> None:
        self._go_to(max(0, self.pages.currentIndex() - 1))

    def _next(self) -> None:
        index = self.pages.currentIndex()
        if index == 0:
            name = self.name_input.text().strip()
            if not name:
                self.error_label.setText("Escribe un nombre para el proyecto.")
                return
            if any(p.display_name == name for p in self.project_manager.list_projects()):
                self.error_label.setText("Ya existe un proyecto con ese nombre; elige otro.")
                return
            self._go_to(1)
        elif index == 1:
            try:
                normalize_target(self.target_input.text())
            except InvalidTarget as exc:
                self.error_label.setText(str(exc))
                return
            self._go_to(2)
        elif self.authorization_checkbox.isChecked():
            self._create()

    # --- Logica de los pasos ----------------------------------------
    def _current_plan(self) -> ProjectPlan:
        return build_plan(
            self.name_input.text(), self.target_input.text(),
            self.subdomains_checkbox.isChecked(), self.lab_checkbox.isChecked(),
        )

    def _update_target_preview(self) -> None:
        try:
            host = normalize_target(self.target_input.text())
        except InvalidTarget:
            self.target_preview.setText("")
            return
        patterns = build_plan("x", host, self.subdomains_checkbox.isChecked(), False).scope_patterns
        self.target_preview.setText("Quedara permitido: " + "  ·  ".join(patterns))

    def _prepare_confirm_page(self) -> None:
        host = normalize_target(self.target_input.text())
        is_local = looks_like_local_target(host)
        # Se sugiere (marca) solo la primera vez para ese host: si el
        # usuario lo desmarca a proposito, no se le vuelve a marcar.
        if is_local and self._lab_suggested_for != host:
            self.lab_checkbox.setChecked(True)
            self._lab_suggested_for = host
        self.lab_hint.setText(
            f"'{host}' es un objetivo local: sin este modo, el escaner lo bloquea por seguridad."
            if is_local else
            "Dejalo sin marcar para un sitio publico: asi nunca se toca por error tu red interna."
        )
        self._refresh_summary()

    def _refresh_summary(self, *_args) -> None:
        if self.pages.currentIndex() != 2:
            return
        plan = self._current_plan()
        modo = "laboratorio local" if plan.lab_mode else "objetivo publico"
        self.summary_label.setText(
            f"<b>Se va a crear:</b> '{plan.name}'<br>"
            f"<b>Alcance permitido:</b> {'  ·  '.join(plan.scope_patterns)}<br>"
            f"<b>Modo:</b> {modo}"
        )

    def _create(self) -> None:
        try:
            self.created_project = create_project_from_plan(self.project_manager, self._current_plan())
        except (ValueError, FileExistsError) as exc:
            self.error_label.setText(str(exc))
            return
        self.accept()
