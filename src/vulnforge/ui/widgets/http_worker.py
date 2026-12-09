"""Hilo de trabajo para enviar solicitudes HTTP sin bloquear la UI de Qt."""
from __future__ import annotations

import asyncio

from PySide6.QtCore import QThread, Signal

from vulnforge.core.http_client import HttpResult, VulnForgeHttpClient
from vulnforge.core.scope_manager import ScopeViolation


class HttpRequestWorker(QThread):
    finished_ok = Signal(object)  # HttpResult
    finished_error = Signal(str)

    def __init__(
        self,
        client: VulnForgeHttpClient,
        method: str,
        url: str,
        headers: dict,
        body: str,
        parent=None,
    ):
        super().__init__(parent)
        self.client = client
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body

    def run(self) -> None:
        try:
            result: HttpResult = asyncio.run(
                self.client.send(self.method, self.url, self.headers, self.body)
            )
            self.finished_ok.emit(result)
        except ScopeViolation as exc:
            self.finished_error.emit(f"Fuera de alcance: {exc}")
        except Exception as exc:  # pragma: no cover - red de seguridad para la UI
            self.finished_error.emit(f"Error inesperado: {exc}")
