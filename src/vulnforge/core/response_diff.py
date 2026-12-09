"""Comparador de dos respuestas HTTP.

Logica pura (sin Qt) para que sea facilmente comprobable: identifica
diferencias de codigo de estado, encabezados (agregados/quitados/
cambiados) y cuerpo (diff unificado de texto + diferencia de tamano).
No afirma que exista una vulnerabilidad: solo describe lo que cambio,
tal como pide la seccion 5 de la especificacion ("Comparador de
respuestas").

Generalizado para comparar CUALQUIER par de transacciones HTTP, no
solo dos pestanas del Repeater: `compare_entries` solo exige que cada
objeto tenga los atributos usados abajo (status_code, response_size,
duration_ms, response_headers, response_body), asi que funciona igual
con un `RepeaterEntry` que con un `HttpTransaction` del HTTP History
completo (Proxy/Crawler/Repeater/manual). El identificador para el
diff (antes iba fijo a `entry.label`) usa `label` si existe y si no
arma uno con `id`/`method`/`url`.
"""
from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from typing import Any


@dataclass
class HeaderDiffEntry:
    key: str
    value_a: str | None
    value_b: str | None


@dataclass
class ResponseDiff:
    status_a: int | None
    status_b: int | None
    status_changed: bool

    size_a: int
    size_b: int
    size_delta: int

    duration_a: float
    duration_b: float

    header_diffs: list[HeaderDiffEntry] = field(default_factory=list)
    body_unified_diff: list[str] = field(default_factory=list)
    body_identical: bool = False

    @property
    def has_any_difference(self) -> bool:
        return (
            self.status_changed
            or bool(self.header_diffs)
            or not self.body_identical
        )


def _diff_headers(headers_a: dict, headers_b: dict) -> list[HeaderDiffEntry]:
    normalized_a = {k.lower(): (k, v) for k, v in headers_a.items()}
    normalized_b = {k.lower(): (k, v) for k, v in headers_b.items()}
    all_keys = sorted(set(normalized_a) | set(normalized_b))

    diffs = []
    for key in all_keys:
        entry_a = normalized_a.get(key)
        entry_b = normalized_b.get(key)
        value_a = entry_a[1] if entry_a else None
        value_b = entry_b[1] if entry_b else None
        if value_a != value_b:
            display_key = (entry_a or entry_b)[0]
            diffs.append(HeaderDiffEntry(key=display_key, value_a=value_a, value_b=value_b))
    return diffs


def _entry_label(entry: Any) -> str:
    label = getattr(entry, "label", None)
    if label:
        return str(label)
    entry_id = getattr(entry, "id", "?")
    method = getattr(entry, "method", "")
    url = getattr(entry, "url", "")
    return f"#{entry_id} {method} {url}".strip()


def compare_entries(entry_a: Any, entry_b: Any) -> ResponseDiff:
    body_a_lines = entry_a.response_body.splitlines(keepends=True)
    body_b_lines = entry_b.response_body.splitlines(keepends=True)
    unified = list(
        difflib.unified_diff(
            body_a_lines,
            body_b_lines,
            fromfile=_entry_label(entry_a),
            tofile=_entry_label(entry_b),
            lineterm="",
        )
    )

    return ResponseDiff(
        status_a=entry_a.status_code,
        status_b=entry_b.status_code,
        status_changed=entry_a.status_code != entry_b.status_code,
        size_a=entry_a.response_size,
        size_b=entry_b.response_size,
        size_delta=entry_b.response_size - entry_a.response_size,
        duration_a=entry_a.duration_ms,
        duration_b=entry_b.duration_ms,
        header_diffs=_diff_headers(entry_a.response_headers, entry_b.response_headers),
        body_unified_diff=unified,
        body_identical=entry_a.response_body == entry_b.response_body,
    )
