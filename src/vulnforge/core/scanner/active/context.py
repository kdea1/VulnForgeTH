"""Contexto compartido que cada regla activa recibe para enviar sus
pruebas: centraliza el chequeo de alcance obligatorio y el presupuesto
de solicitudes, para que ninguna regla individual pueda saltarselos.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field

import httpx

from vulnforge.core.scope_manager import ScopeManager


@dataclass
class ActiveScanContext:
    client: httpx.Client
    scope_manager: ScopeManager
    transaction_id: int | None
    baseline_method: str
    baseline_url: str
    baseline_headers: dict
    baseline_body: str
    baseline_status: int | None
    baseline_response_body: str
    max_requests: int
    stop_event: threading.Event | None = None
    requests_used: int = field(default=0, init=False)

    def budget_exhausted(self) -> bool:
        return self.requests_used >= self.max_requests

    def send(self, method: str, url: str, headers: dict, body: str) -> httpx.Response | None:
        """Envia una solicitud de prueba, o devuelve None sin enviar nada
        si: se agoto el presupuesto, se pidio detener el escaneo, o la URL
        no esta permitida por el alcance del proyecto (defensa en
        profundidad: la regla que llama deberia haber comprobado el
        alcance antes, pero esto es lo que de verdad lo impide).
        """
        if self.stop_event is not None and self.stop_event.is_set():
            return None
        if self.budget_exhausted():
            return None
        if not self.scope_manager.check(url).allowed:
            return None

        self.requests_used += 1
        try:
            content = body.encode("utf-8") if isinstance(body, str) else body
            return self.client.request(method, url, headers=headers, content=content or None)
        except httpx.HTTPError:
            return None
