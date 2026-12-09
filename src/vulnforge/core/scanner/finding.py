"""Tipos de datos compartidos por todos los motores de analisis (pasivo y,
mas adelante, activo): que es una "solicitud+respuesta analizable" y que
es un "hallazgo".

Son dataclasses puras (sin SQLAlchemy ni Qt) para que las reglas se
puedan escribir y probar sin levantar una base de datos ni una interfaz.
`core.project_manager` es quien traduce un `HttpTransaction` de la base
de datos a un `PassiveExchange`, y un `Finding` a una fila de la tabla
`findings`.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PassiveExchange:
    """Una transaccion HTTP ya registrada (Repeater, Proxy, ...), lista
    para que las reglas pasivas la analicen. No se envia ninguna
    solicitud nueva: esto es exactamente la diferencia entre el analisis
    pasivo y el activo (seccion 9 de la especificacion).
    """

    transaction_id: int | None
    method: str
    url: str
    request_headers: dict
    response_headers: dict
    response_body: str
    status_code: int | None
    request_body: str = ""


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str  # Severity.value
    confidence: str  # ConfidenceLevel.value
    url: str
    method: str
    evidence: str
    description: str
    recommendation: str
    transaction_id: int | None = None
    references: list[str] = field(default_factory=list)
    engine: str = "passive"  # "passive" | "active" - que motor lo genero
