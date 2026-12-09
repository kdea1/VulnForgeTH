"""Configurar las credenciales de integraciones (GitHub/Jira) para crear
tickets desde un hallazgo. Se guardan cifradas en disco (ver
core.integrations.credential_store) - nunca en texto plano ni en el
propio proyecto .vfproj.
"""
from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.integrations.credential_store import CredentialStore


class IntegrationsDialog(QDialog):
    def __init__(self, store: CredentialStore, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Integraciones: GitHub / Jira")
        self.setObjectName("Wizard")
        self.resize(480, 300)
        self.store = store

        layout = QVBoxLayout(self)
        intro = QLabel(
            "Las credenciales quedan cifradas en disco (~/.vulnforge), nunca en texto plano "
            "ni dentro del archivo del proyecto."
        )
        intro.setObjectName("CardCaption")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        tabs = QTabWidget()
        tabs.addTab(self._github_tab(), "GitHub")
        tabs.addTab(self._jira_tab(), "Jira")
        layout.addWidget(tabs, stretch=1)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Cerrar")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)

        self._load_existing()

    def _github_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        self.gh_repo = QLineEdit()
        self.gh_repo.setPlaceholderText("owner/repositorio")
        self.gh_token = QLineEdit()
        self.gh_token.setEchoMode(QLineEdit.EchoMode.Password)
        self.gh_token.setPlaceholderText("Personal Access Token (permiso 'repo' o 'issues:write')")
        save_btn = QPushButton("Guardar")
        save_btn.clicked.connect(self._save_github)
        form.addRow("Repositorio:", self.gh_repo)
        form.addRow("Token:", self.gh_token)
        form.addRow("", save_btn)
        return page

    def _jira_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        self.jira_url = QLineEdit()
        self.jira_url.setPlaceholderText("https://tuempresa.atlassian.net")
        self.jira_email = QLineEdit()
        self.jira_email.setPlaceholderText("tu@correo.com")
        self.jira_token = QLineEdit()
        self.jira_token.setEchoMode(QLineEdit.EchoMode.Password)
        self.jira_token.setPlaceholderText("API token (nunca tu contraseña)")
        self.jira_project = QLineEdit()
        self.jira_project.setPlaceholderText("Clave del proyecto, ej: SEC")
        save_btn = QPushButton("Guardar")
        save_btn.clicked.connect(self._save_jira)
        form.addRow("URL base:", self.jira_url)
        form.addRow("Email:", self.jira_email)
        form.addRow("API token:", self.jira_token)
        form.addRow("Proyecto:", self.jira_project)
        form.addRow("", save_btn)
        return page

    def _load_existing(self) -> None:
        github = self.store.get("github") or {}
        self.gh_repo.setText(github.get("repo", ""))
        self.gh_token.setText(github.get("token", ""))
        jira = self.store.get("jira") or {}
        self.jira_url.setText(jira.get("base_url", ""))
        self.jira_email.setText(jira.get("email", ""))
        self.jira_token.setText(jira.get("api_token", ""))
        self.jira_project.setText(jira.get("project_key", ""))

    def _save_github(self) -> None:
        if not self.gh_repo.text().strip() or not self.gh_token.text().strip():
            QMessageBox.warning(self, "Faltan datos", "Completa el repositorio y el token.")
            return
        self.store.set("github", {"repo": self.gh_repo.text().strip(), "token": self.gh_token.text().strip()})
        QMessageBox.information(self, "Guardado", "Credenciales de GitHub guardadas.")

    def _save_jira(self) -> None:
        if not all([self.jira_url.text().strip(), self.jira_email.text().strip(),
                     self.jira_token.text().strip(), self.jira_project.text().strip()]):
            QMessageBox.warning(self, "Faltan datos", "Completa todos los campos de Jira.")
            return
        self.store.set("jira", {
            "base_url": self.jira_url.text().strip(), "email": self.jira_email.text().strip(),
            "api_token": self.jira_token.text().strip(), "project_key": self.jira_project.text().strip(),
        })
        QMessageBox.information(self, "Guardado", "Credenciales de Jira guardadas.")
