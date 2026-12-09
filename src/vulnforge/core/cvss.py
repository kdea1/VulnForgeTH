"""Calculadora de CVSS 3.1 (Base Score), siguiendo la especificacion
oficial de FIRST (https://www.first.org/cvss/v3.1/specification-document).
Funciones puras: no dependen de Qt ni de la base de datos, para poder
probarlas con los vectores de ejemplo oficiales.
"""
from __future__ import annotations

from dataclasses import dataclass

_METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_S = {"U": "unchanged", "C": "changed"}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

_VALID_VALUES = {
    "AV": set(_AV), "AC": set(_AC), "PR": {"N", "L", "H"}, "UI": set(_UI),
    "S": set(_S), "C": set(_CIA), "I": set(_CIA), "A": set(_CIA),
}

_METRIC_LABELS = {
    "AV": "Vector de ataque", "AC": "Complejidad de ataque", "PR": "Privilegios requeridos",
    "UI": "Interaccion del usuario", "S": "Alcance (Scope)",
    "C": "Confidencialidad", "I": "Integridad", "A": "Disponibilidad",
}

_VALUE_LABELS = {
    "AV": {"N": "Red (N)", "A": "Adyacente (A)", "L": "Local (L)", "P": "Fisico (P)"},
    "AC": {"L": "Baja (L)", "H": "Alta (H)"},
    "PR": {"N": "Ninguno (N)", "L": "Bajo (L)", "H": "Alto (H)"},
    "UI": {"N": "Ninguna (N)", "R": "Requerida (R)"},
    "S": {"U": "Sin cambios (U)", "C": "Cambiado (C)"},
    "C": {"N": "Ninguno (N)", "L": "Bajo (L)", "H": "Alto (H)"},
    "I": {"N": "Ninguno (N)", "L": "Bajo (L)", "H": "Alto (H)"},
    "A": {"N": "Ninguno (N)", "L": "Bajo (L)", "H": "Alto (H)"},
}

# Alias publicos para la UI (el combo de cada metrica).
METRIC_ORDER = _METRIC_ORDER
METRIC_LABELS = _METRIC_LABELS
VALUE_LABELS = _VALUE_LABELS
DEFAULT_METRICS = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "N"}


class InvalidCvssVectorError(ValueError):
    pass


@dataclass(frozen=True)
class CvssResult:
    vector: str
    score: float
    severity: str


def _roundup(value: float) -> float:
    # Misma funcion que usa la calculadora oficial de FIRST, para evitar
    # errores de redondeo de punto flotante (p.ej. 4.0200000000000005).
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000
    return (int_input // 10000 + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    text = vector.strip()
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    elif text.startswith("CVSS:3.0/"):
        raise InvalidCvssVectorError("Solo se soporta CVSS 3.1, no 3.0.")
    parts = [p for p in text.split("/") if p]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise InvalidCvssVectorError(f"Segmento invalido: '{part}'")
        key, value = part.split(":", 1)
        if key not in _VALID_VALUES:
            raise InvalidCvssVectorError(f"Metrica desconocida: '{key}'")
        if value not in _VALID_VALUES[key]:
            raise InvalidCvssVectorError(f"Valor invalido para {key}: '{value}'")
        metrics[key] = value
    missing = [m for m in _METRIC_ORDER if m not in metrics]
    if missing:
        raise InvalidCvssVectorError(f"Faltan metricas obligatorias: {', '.join(missing)}")
    return metrics


def build_vector(metrics: dict[str, str]) -> str:
    missing = [m for m in _METRIC_ORDER if m not in metrics]
    if missing:
        raise InvalidCvssVectorError(f"Faltan metricas obligatorias: {', '.join(missing)}")
    body = "/".join(f"{m}:{metrics[m]}" for m in _METRIC_ORDER)
    return f"CVSS:3.1/{body}"


def severity_rating(score: float) -> str:
    if score <= 0.0:
        return "Ninguna"
    if score < 4.0:
        return "Baja"
    if score < 7.0:
        return "Media"
    if score < 9.0:
        return "Alta"
    return "Critica"


def compute_base_score(vector: str) -> CvssResult:
    metrics = parse_vector(vector)
    changed = metrics["S"] == "C"
    pr_table = _PR_CHANGED if changed else _PR_UNCHANGED

    c = _CIA[metrics["C"]]
    i = _CIA[metrics["I"]]
    a = _CIA[metrics["A"]]
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    exploitability = (
        8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr_table[metrics["PR"]] * _UI[metrics["UI"]]
    )

    if impact <= 0:
        base_score = 0.0
    elif changed:
        base_score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = _roundup(min(impact + exploitability, 10.0))

    normalized = build_vector(metrics)
    return CvssResult(vector=normalized, score=round(base_score, 1), severity=severity_rating(base_score))
