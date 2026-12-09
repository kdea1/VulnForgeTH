"""Listas de valores integradas para el Intruder (seccion 6 de la
especificacion: "Generadores de valores"). El analista puede usarlas
tal cual o escribir su propio diccionario en la UI; estas son solo un
punto de partida comun para validar como maneja la aplicacion distintos
tipos de entrada.
"""
from __future__ import annotations

BUILTIN_PAYLOAD_SETS: dict[str, list[str]] = {
    "numeros_y_booleanos": ["0", "1", "-1", "true", "false", "null", ""],
    "valores_limite": [
        "0", "-1", "2147483647", "2147483648", "-2147483648",
        "9999999999999999", "", " ", "A" * 5000,
    ],
    "caracteres_especiales_sql": [
        "'", "''", "' OR '1'='1", "' AND '1'='2", '"', "`", ";--", "/*", "*/",
    ],
    "marcadores_xss": [
        '"><svg onload=alert(1)>',
        "<script>alert(1)</script>",
        "'><img src=x onerror=alert(1)>",
    ],
    "path_traversal": [
        "../", "../../", "..\\..\\", "%2e%2e%2f", "....//",
        "/etc/passwd", "C:\\Windows\\win.ini",
    ],
    "confusion_de_tipos": ["0", "1", "true", "false", "[]", "{}", "null", "NaN", "Infinity"],
}


def list_builtin_payload_sets() -> list[str]:
    return sorted(BUILTIN_PAYLOAD_SETS.keys())


def get_builtin_payload_set(name: str) -> list[str]:
    return list(BUILTIN_PAYLOAD_SETS.get(name, []))
