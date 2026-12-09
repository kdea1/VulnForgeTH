"""Harness de validacion: mide si los MOTORES de VulnForge detectan lo
que deben y NO detectan lo que no deben, contra un ground-truth conocido.

A diferencia de los tests unitarios (que prueban que el codigo hace lo que
se escribio), este harness prueba que las DETECCIONES son correctas:
corre los motores reales sobre casos etiquetados y mide verdaderos
positivos, falsos positivos y falsos negativos -> precision y recall por
regla y globales. Es la base de la reproducibilidad y de la reduccion
honesta de falsos positivos.

Dos fuentes de casos, mismo runner:
- `corpus`: casos HTTP etiquetados en disco (offline, sin red ni Docker,
  corre en CI). Es lo que hay ahora.
- (futuro) objetivos vivos en Docker: implementarian la misma interfaz
  `CaseSource` y alimentarian el mismo runner.
"""
from __future__ import annotations

from vulnforge.core.validation.corpus import LabeledCase, load_corpus
from vulnforge.core.validation.live import (
    LiveProbe,
    LiveTarget,
    load_live_target,
    run_live_validation,
)
from vulnforge.core.validation.runner import (
    CaseResult,
    RuleMetrics,
    ValidationReport,
    aggregate,
    run_validation,
    score_case,
)

__all__ = [
    "LabeledCase",
    "load_corpus",
    "CaseResult",
    "RuleMetrics",
    "ValidationReport",
    "run_validation",
    "score_case",
    "aggregate",
    "LiveProbe",
    "LiveTarget",
    "load_live_target",
    "run_live_validation",
]
