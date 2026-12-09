"""Pinta la barra de titulo NATIVA de Windows con los colores de la marca
(si no, Windows la dibuja blanca y desentona con toda la interfaz oscura).

Usa DwmSetWindowAttribute: modo oscuro (Windows 10 1809+) y, en Windows
11, color de fondo, de texto y del borde de la ventana. En sistemas que
no soportan un atributo la llamada solo devuelve un codigo de error y no
cambia nada - nunca rompe el arranque. Fuera de Windows (o con la
plataforma "offscreen" de las pruebas) no hace nada.
"""
from __future__ import annotations

import sys

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QWidget

_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DWMWA_BORDER_COLOR = 34
_DWMWA_CAPTION_COLOR = 35
_DWMWA_TEXT_COLOR = 36


def _colorref(hex_color: str) -> int:
    """'#RRGGBB' -> COLORREF de Windows (0x00BBGGRR)."""
    r, g, b = int(hex_color[1:3], 16), int(hex_color[3:5], 16), int(hex_color[5:7], 16)
    return (b << 16) | (g << 8) | r


def apply_brand_titlebar(window: QWidget, caption: str, text: str, border: str) -> bool:
    if sys.platform != "win32" or QGuiApplication.platformName() != "windows":
        return False
    try:
        import ctypes

        hwnd = int(window.winId())
        dwmapi = ctypes.windll.dwmapi

        def set_attribute(attribute: int, value: int) -> None:
            data = ctypes.c_int(value)
            dwmapi.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(data), ctypes.sizeof(data))

        set_attribute(_DWMWA_USE_IMMERSIVE_DARK_MODE, 1)
        set_attribute(_DWMWA_CAPTION_COLOR, _colorref(caption))
        set_attribute(_DWMWA_TEXT_COLOR, _colorref(text))
        set_attribute(_DWMWA_BORDER_COLOR, _colorref(border))
        return True
    except (OSError, AttributeError, ValueError):
        return False
