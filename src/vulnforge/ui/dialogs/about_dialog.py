"""Dialogo "Acerca de": version, creador y resumen de todo lo que trae
la herramienta - pensado para que cualquiera que la abra por primera
vez (o un cliente al que se le entrega el ejecutable) vea de un
vistazo que no es una maqueta, sin tener que leer el ROADMAP.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
)

from vulnforge import __version__
from vulnforge.ui.icons import logo_pixmap

CREATOR_NAME = "Ernesto López"

_FEATURES_HTML = """
<h3>Proxy &amp; trafico</h3>
<ul>
<li>Proxy HTTP/HTTPS con CA local (MITM), intercepcion de solicitudes y de respuestas</li>
<li>Match &amp; Replace: reglas que modifican requests/responses automaticamente</li>
<li>WebSocket: relevo transparente, historial, y pausa/edicion de mensajes en vivo</li>
<li>Repeater con pestanas multiples y comparador de respuestas</li>
</ul>
<h3>Escaneo de vulnerabilidades</h3>
<ul>
<li>Escaner pasivo: headers de seguridad, cookies, CORS, informacion expuesta, contenido mixto, JWT inseguro</li>
<li>Escaner activo: SQLi, XSS (reflejado y almacenado), SSRF, XXE, SSTI, Command Injection, Path Traversal, HTTP Request Smuggling, IDOR/BOLA</li>
<li>Intruder: sniper, pitchfork y cluster bomb con diccionarios integrados</li>
<li>Motor de reglas personalizadas (sin ejecutar codigo arbitrario)</li>
</ul>
<h3>Reconocimiento</h3>
<ul>
<li>Crawler HTTP y con navegador real (Playwright) para SPAs</li>
<li>TLS Analyzer, JS Analyzer (secretos), DNS &amp; Assets</li>
<li>Correlacion automatica con CVEs del NVD publico</li>
</ul>
<h3>API &amp; autenticacion</h3>
<ul>
<li>Importacion de OpenAPI/Swagger y GraphQL, comparador de cobertura</li>
<li>Perfiles de autenticacion, OAuth2 asistido (Client Credentials y Authorization Code + PKCE)</li>
<li>Comparador de permisos real entre dos identidades (IDOR/BOLA confirmado)</li>
</ul>
<h3>Analisis, evidencia e informes</h3>
<ul>
<li>Cadenas de ataque con grafo visual, centro de evidencias con deduplicacion</li>
<li>Informes PDF/HTML/JSON/CSV/SARIF con redaccion automatica de secretos</li>
<li>Comparador y tendencia entre escaneos, exportacion de tickets a GitHub/Jira (Pro)</li>
</ul>
<h3>Integracion</h3>
<ul>
<li>Modo CLI/headless (<code>python -m vulnforge.cli</code>) para pipelines de CI, con gate por severidad</li>
</ul>
"""


class AboutDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Acerca de VulnForgeTH")
        self.setObjectName("Wizard")
        self.resize(560, 520)

        layout = QVBoxLayout(self)

        header_row = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(logo_pixmap(48))
        logo.setFixedSize(48, 48)
        header_row.addWidget(logo)

        texts = QVBoxLayout()
        texts.setSpacing(2)
        title = QLabel("VulnForgeTH")
        title.setObjectName("BrandWordmark")
        version_label = QLabel(f"Version {__version__}")
        version_label.setObjectName("CardCaption")
        creator_label = QLabel(f"Creador: {CREATOR_NAME}")
        creator_label.setObjectName("CardCaption")
        texts.addWidget(title)
        texts.addWidget(version_label)
        texts.addWidget(creator_label)
        header_row.addLayout(texts, stretch=1)
        layout.addLayout(header_row)

        features = QTextEdit()
        features.setReadOnly(True)
        features.setHtml(_FEATURES_HTML)
        layout.addWidget(features, stretch=1)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Cerrar")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)
