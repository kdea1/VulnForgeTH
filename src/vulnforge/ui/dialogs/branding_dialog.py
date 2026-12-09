"""Dialogo para configurar la marca (white-label) de los informes PDF.
Se guarda en ~/.vulnforge/branding.json (ver core.reports.branding),
no por proyecto: una consultora usa la misma marca en todas sus
auditorias.
"""
from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from vulnforge.core.reports.branding import ReportBranding, load_branding, save_branding


class BrandingDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Configurar marca (white-label)")
        self.setObjectName("Wizard")
        self.resize(480, 320)

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Si entregas el informe a tu propio cliente, podes reemplazar el logo/nombre/color de "
            "VulnForgeTH por los tuyos. Dejalo todo vacio para usar la identidad visual por defecto. "
            "Se guarda en esta maquina (~/.vulnforge), no dentro del proyecto."
        )
        intro.setWordWrap(True)
        intro.setObjectName("CardCaption")
        layout.addWidget(intro)

        form = QFormLayout()
        self.firm_name_input = QLineEdit()
        self.firm_name_input.setPlaceholderText("Ej: Acme Security")
        form.addRow("Nombre de la firma:", self.firm_name_input)

        logo_row = QHBoxLayout()
        self.logo_path_input = QLineEdit()
        self.logo_path_input.setPlaceholderText("Ruta a un logo propio (PNG/JPG), opcional")
        browse_btn = QPushButton("Elegir archivo...")
        browse_btn.clicked.connect(self._browse_logo)
        logo_row.addWidget(self.logo_path_input, stretch=1)
        logo_row.addWidget(browse_btn)
        form.addRow("Logo:", logo_row)

        self.accent_color_input = QLineEdit()
        self.accent_color_input.setPlaceholderText("Ej: #2563eb (hex), opcional")
        form.addRow("Color de acento:", self.accent_color_input)

        self.footer_text_input = QLineEdit()
        self.footer_text_input.setPlaceholderText("Ej: Confidencial - propiedad de Acme Security")
        form.addRow("Texto de confidencialidad:", self.footer_text_input)

        self.contact_email_input = QLineEdit()
        self.contact_email_input.setPlaceholderText("Ej: contacto@acme-security.test")
        form.addRow("Email de contacto:", self.contact_email_input)
        layout.addLayout(form)

        self._load_current()

        buttons_row = QHBoxLayout()
        clear_btn = QPushButton("Quitar marca propia (volver a VulnForgeTH)")
        clear_btn.clicked.connect(self._clear)
        save_btn = QPushButton("Guardar")
        save_btn.clicked.connect(self._save)
        buttons_row.addWidget(clear_btn)
        buttons_row.addStretch(1)
        buttons_row.addWidget(save_btn)
        layout.addLayout(buttons_row)

    def _load_current(self) -> None:
        current = load_branding()
        self.firm_name_input.setText(current.firm_name)
        self.logo_path_input.setText(current.logo_path)
        self.accent_color_input.setText(current.accent_color)
        self.footer_text_input.setText(current.footer_text)
        self.contact_email_input.setText(current.contact_email)

    def _browse_logo(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Elegir logo", "", "Imagenes (*.png *.jpg *.jpeg)")
        if path_str:
            self.logo_path_input.setText(path_str)

    def _save(self) -> None:
        save_branding(ReportBranding(
            firm_name=self.firm_name_input.text().strip(),
            logo_path=self.logo_path_input.text().strip(),
            accent_color=self.accent_color_input.text().strip(),
            footer_text=self.footer_text_input.text().strip(),
            contact_email=self.contact_email_input.text().strip(),
        ))
        self.accept()

    def _clear(self) -> None:
        save_branding(ReportBranding())
        self.accept()
