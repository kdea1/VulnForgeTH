"""Editor de solicitudes/respuestas HTTP con vistas Raw / Headers / Body.

Fase 1 implementa Raw, Headers y Body (Pretty/JSON/Hex llegan en fases
posteriores junto al Inspector completo).
"""
from __future__ import annotations

from urllib.parse import urlparse

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from vulnforge.ui.widgets.status_colors import status_color as _status_color


class HttpRequestEditor(QWidget):
    """Permite editar metodo, URL, encabezados y cuerpo de una solicitud."""

    HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        top_row = QHBoxLayout()
        self.method_combo = QComboBox()
        self.method_combo.addItems(self.HTTP_METHODS)
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://objetivo-autorizado.test/ruta")
        top_row.addWidget(self.method_combo)
        top_row.addWidget(self.url_input, stretch=1)
        layout.addLayout(top_row)

        self.tabs = QTabWidget()
        self.headers_edit = QPlainTextEdit()
        self.headers_edit.setPlaceholderText("Header-Name: valor\nOtro-Header: valor")
        self.body_edit = QPlainTextEdit()
        self.raw_edit = QPlainTextEdit()
        self.raw_edit.setReadOnly(True)

        self.tabs.addTab(self.headers_edit, "Headers")
        self.tabs.addTab(self.body_edit, "Body")
        self.tabs.addTab(self.raw_edit, "Raw")
        layout.addWidget(self.tabs)

        self.headers_edit.textChanged.connect(self._refresh_raw)
        self.body_edit.textChanged.connect(self._refresh_raw)
        self.url_input.textChanged.connect(self._refresh_raw)
        self.method_combo.currentTextChanged.connect(self._refresh_raw)

    def headers_dict(self) -> dict:
        headers = {}
        for line in self.headers_edit.toPlainText().splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()
        return headers

    def set_headers_dict(self, headers: dict) -> None:
        text = "\n".join(f"{k}: {v}" for k, v in headers.items())
        self.headers_edit.setPlainText(text)

    def _refresh_raw(self) -> None:
        url = self.url_input.text()
        parsed = urlparse(url) if url else None
        path = parsed.path or "/" if parsed else "/"
        if parsed and parsed.query:
            path += f"?{parsed.query}"
        lines = [f"{self.method_combo.currentText()} {path or '/'} HTTP/1.1"]
        if parsed and parsed.hostname:
            host_line = parsed.hostname
            if parsed.port:
                host_line += f":{parsed.port}"
            lines.append(f"Host: {host_line}")
        lines.extend(
            f"{k}: {v}" for k, v in self.headers_dict().items()
        )
        body = self.body_edit.toPlainText()
        raw = "\n".join(lines)
        if body:
            raw += "\n\n" + body
        self.raw_edit.setPlainText(raw)

    def to_cli_curl(self) -> str:
        parts = ["curl", "-X", self.method_combo.currentText(), f'"{self.url_input.text()}"']
        for key, value in self.headers_dict().items():
            parts.append(f'-H "{key}: {value}"')
        body = self.body_edit.toPlainText()
        if body:
            escaped = body.replace('"', '\\"')
            parts.append(f'-d "{escaped}"')
        return " ".join(parts)


class HttpResponseViewer(QWidget):
    """Muestra el resultado de una solicitud: estado, encabezados y cuerpo."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.status_label = QLineEdit()
        self.status_label.setReadOnly(True)
        layout.addWidget(self.status_label)

        self.tabs = QTabWidget()
        self.headers_view = QPlainTextEdit()
        self.headers_view.setReadOnly(True)
        self.body_view = QPlainTextEdit()
        self.body_view.setReadOnly(True)
        self.tabs.addTab(self.body_view, "Body")
        self.tabs.addTab(self.headers_view, "Headers")
        layout.addWidget(self.tabs)

    def display(
        self,
        status_code: int | None,
        duration_ms: float,
        size_bytes: int,
        headers: dict,
        body: str,
        error: str = "",
    ) -> None:
        if error:
            self.status_label.setText(f"ERROR: {error}")
        else:
            self.status_label.setText(
                f"HTTP {status_code}  |  {duration_ms:.0f} ms  |  {size_bytes} bytes"
            )
        color = _status_color(status_code, error)
        self.status_label.setStyleSheet(f"color: {color}; font-weight: 600;" if color else "")
        self.headers_view.setPlainText(
            "\n".join(f"{k}: {v}" for k, v in headers.items())
        )
        self.body_view.setPlainText(body)
