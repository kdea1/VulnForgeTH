"""Historial en memoria de envios del Repeater, compartido entre pestanas.

No se persiste en la base de datos del proyecto (eso ya lo hace
HttpTransaction con source="repeater"): este historial es una capa mas
liviana, pensada solo para comparar dos envios durante la sesion actual
de analisis, igual que el "historial de cambios" de un Repeater
profesional.
"""
from __future__ import annotations

import datetime as _dt
import itertools
from dataclasses import dataclass, field

_id_counter = itertools.count(1)


@dataclass
class RepeaterEntry:
    id: int
    tab_label: str
    method: str
    url: str
    request_headers: dict
    request_body: str
    status_code: int | None
    response_headers: dict
    response_body: str
    response_size: int
    duration_ms: float
    error: str
    created_at: _dt.datetime = field(default_factory=_dt.datetime.now)

    @property
    def label(self) -> str:
        status = str(self.status_code) if self.status_code else (self.error or "ERR")
        ts = self.created_at.strftime("%H:%M:%S")
        return f"#{self.id} [{self.tab_label}] {ts} - {self.method} {status}"


class RepeaterHistoryStore:
    """Guarda cada envio realizado desde cualquier pestana del Repeater."""

    def __init__(self):
        self._entries: dict[int, RepeaterEntry] = {}

    def add(
        self,
        tab_label: str,
        method: str,
        url: str,
        request_headers: dict,
        request_body: str,
        status_code: int | None,
        response_headers: dict,
        response_body: str,
        response_size: int,
        duration_ms: float,
        error: str = "",
    ) -> RepeaterEntry:
        entry = RepeaterEntry(
            id=next(_id_counter),
            tab_label=tab_label,
            method=method,
            url=url,
            request_headers=dict(request_headers),
            request_body=request_body,
            status_code=status_code,
            response_headers=dict(response_headers),
            response_body=response_body,
            response_size=response_size,
            duration_ms=duration_ms,
            error=error,
        )
        self._entries[entry.id] = entry
        return entry

    def get(self, entry_id: int) -> RepeaterEntry | None:
        return self._entries.get(entry_id)

    def list(self) -> list[RepeaterEntry]:
        return sorted(self._entries.values(), key=lambda e: e.id)

    def list_for_tab(self, tab_label: str) -> list[RepeaterEntry]:
        return [e for e in self.list() if e.tab_label == tab_label]

    def clear(self) -> None:
        self._entries.clear()
