"""Configuracion de logging centralizada.

Regla de seguridad: nunca se registran encabezados sensibles (Authorization,
Cookie, Set-Cookie, X-Api-Key) en texto plano. Usar redact_headers() de
core.http_client antes de loggear cualquier diccionario de encabezados.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

LOG_DIR = Path.home() / ".vulnforge" / "logs"


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("vulnforge")
    if logger.handlers:
        return logger  # ya configurado

    logger.setLevel(level)
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    )

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    file_handler = logging.FileHandler(LOG_DIR / "vulnforge.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger
