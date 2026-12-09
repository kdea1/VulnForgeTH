"""Extraccion heuristica de posibles endpoints dentro de archivos JS.

Es deliberadamente una heuristica basada en expresiones regulares (busca
cadenas entre comillas que parecen rutas o URLs), no un parser de
JavaScript. Puede generar falsos positivos (cadenas que no son
endpoints) y falsos negativos (endpoints construidos dinamicamente en
tiempo de ejecucion). Esto se documenta explicitamente para no hacer
pasar una heuristica por un analisis exacto.
"""
from __future__ import annotations

import re

_CANDIDATE_RE = re.compile(
    r"""["'](?P<value>(?:https?://[^"'\s]{4,300})|(?:/[A-Za-z0-9_\-./%]{1,300}))["']"""
)

_STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".css", ".map",
)


def extract_endpoints_from_js(text: str) -> list[str]:
    """Devuelve rutas/URLs candidatas encontradas en `text`, sin duplicados
    y excluyendo las que claramente apuntan a recursos estaticos.
    """
    found: set[str] = set()
    for match in _CANDIDATE_RE.finditer(text):
        candidate = match.group("value")
        path_only = candidate.split("?", 1)[0].split("#", 1)[0].lower()
        if path_only.endswith(_STATIC_EXTENSIONS):
            continue
        if len(candidate) < 2:
            continue
        found.add(candidate)
    return sorted(found)
