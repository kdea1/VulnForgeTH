"""Color segun el resultado de una transaccion HTTP, para pintar
columnas de estado consistentemente en toda la app (Dashboard, Proxy,
Crawler, Repeater): verde 2xx, amarillo 4xx, rojo 5xx/error, sin color
para todo lo demas (no hay nada que destacar).
"""
from __future__ import annotations

from vulnforge.ui.theme import SEVERITY_COLORS


def status_color(status_code: int | None, error: str) -> str | None:
    if error or (status_code and status_code >= 500):
        return SEVERITY_COLORS["critical"]
    if status_code and status_code >= 400:
        return SEVERITY_COLORS["medium"]
    if status_code and 200 <= status_code < 300:
        return "#4caf50"
    return None


_METHOD_COLORS = {
    "GET": "#8a8fff",
    "HEAD": "#8a8fff",
    "OPTIONS": "#a9adc1",
    "POST": "#4caf50",
    "PUT": "#e0c23f",
    "PATCH": "#e0c23f",
    "DELETE": SEVERITY_COLORS["critical"],
}


def method_color(method: str) -> str | None:
    """Color por metodo HTTP (lectura azul, creacion verde, modificacion
    amarillo, borrado rojo), para escanear una lista de endpoints de un
    vistazo y ver donde estan los que cambian estado."""
    return _METHOD_COLORS.get((method or "").upper())


def status_pill_style(color: str) -> str:
    """Estilo de 'pastilla' (texto + borde del mismo color) usado para
    las etiquetas de estado de servicios en ejecucion (proxy, crawler)."""
    return f"color: {color}; font-weight: 600; padding: 2px 10px; border: 1px solid {color}; border-radius: 10px;"
