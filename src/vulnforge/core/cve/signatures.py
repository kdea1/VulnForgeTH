"""Extraccion de senales de tecnologia (producto + version) a partir de
encabezados HTTP ya capturados (Server, X-Powered-By). NO hace ninguna
solicitud de red nueva: trabaja sobre encabezados que el proyecto YA
tiene guardados en su historial (Repeater/Proxy/Crawler).

Es deliberadamente simple (solo "Producto/version") en vez de una base
de huellas digitales completa (CMS, frameworks JS, etc.): cubre el caso
mas comun y mas confiable (el propio servidor/framework anunciandose a
si mismo), que es tambien la senal que ya usaba la regla pasiva
`server-banner-version`/`x-powered-by-disclosure`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_PRODUCT_VERSION_RE = re.compile(
    r"(?P<product>[A-Za-z][A-Za-z0-9_.\-]*)/(?P<version>\d+(?:\.\d+){1,3}[A-Za-z0-9.\-]*)"
)

# Encabezados donde tiene sentido buscar un producto+version anunciado
# por el propio servidor (nunca el cuerpo de la respuesta: eso es ruido).
_SIGNAL_HEADERS = ("server", "x-powered-by")


@dataclass(frozen=True)
class TechSignal:
    product: str
    version: str
    header_name: str
    raw_header: str


def extract_tech_signals(headers: dict) -> list[TechSignal]:
    """Busca patrones "Producto/version" (ej. "Apache/2.4.49", "PHP/7.4.3")
    en los encabezados `Server` y `X-Powered-By`. Puede devolver mas de
    una senal por encabezado (ej. "Apache/2.4.49 (Unix) PHP/7.4.3" trae
    dos productos distintos en el mismo valor de `Server`).
    """
    lower = {str(k).lower(): v for k, v in (headers or {}).items()}
    signals: list[TechSignal] = []
    for header_name in _SIGNAL_HEADERS:
        value = lower.get(header_name)
        if not value:
            continue
        for match in _PRODUCT_VERSION_RE.finditer(value):
            signals.append(
                TechSignal(
                    product=match.group("product"),
                    version=match.group("version"),
                    header_name=header_name,
                    raw_header=value,
                )
            )
    return signals
