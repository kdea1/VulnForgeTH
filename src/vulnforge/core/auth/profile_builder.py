"""Construye el diccionario de encabezados de un AuthProfile a partir de
un tipo de autenticacion y un valor crudo, para no repetir esta logica
entre la UI y las pruebas.
"""
from __future__ import annotations

import base64

AUTH_TYPES = ("none", "cookie", "bearer", "basic", "custom_header")


def build_auth_headers(
    auth_type: str, value: str = "", custom_header_name: str = "Authorization"
) -> dict:
    """`value` depende de `auth_type`:
    - "none": se ignora, devuelve {}.
    - "cookie": el valor completo de la cookie (ej. "session=abc123").
    - "bearer": solo el token (sin el prefijo "Bearer ").
    - "basic": "usuario:clave" (se codifica en base64 aqui).
    - "custom_header": el valor crudo del encabezado, usando
      `custom_header_name` como nombre.
    """
    if auth_type == "none" or not value:
        return {}
    if auth_type == "cookie":
        return {"Cookie": value}
    if auth_type == "bearer":
        return {"Authorization": f"Bearer {value}"}
    if auth_type == "basic":
        encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}
    if auth_type == "custom_header":
        return {custom_header_name: value}
    raise ValueError(f"Tipo de autenticacion desconocido: {auth_type!r}")
