"""Helpers compartidos por los analizadores de JavaScript client-side."""
from __future__ import annotations


def looks_like_js(url: str, content_type: str) -> bool:
    """True si la transaccion parece un archivo JavaScript, por su
    Content-Type o por la extension de la URL (ignorando query string)."""
    return "javascript" in (content_type or "").lower() or (url or "").lower().split("?")[0].endswith(".js")


def content_type_of(headers: dict) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == "content-type":
            return value
    return ""
