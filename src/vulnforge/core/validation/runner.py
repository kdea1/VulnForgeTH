"""Runner del harness: corre los motores reales sobre cada caso
etiquetado y mide verdaderos positivos (TP), falsos positivos (FP) y
falsos negativos (FN), por regla y globales.

Definiciones (honestas, sin inflar):
- TP: un rule_id que el caso declara en `expected_rule_ids` y el motor SI
  detecto.
- FN: un `expected_rule_ids` que el motor NO detecto (deteccion perdida).
- FP: un rule_id que el motor detecto y el caso declara en
  `forbidden_rule_ids` (falso positivo explicito). En modo `strict`,
  ademas cuenta como FP cualquier rule_id detectado que no este en
  `expected_rule_ids` ni en el conjunto `ignore` (ruido no etiquetado).

precision = TP / (TP + FP)   recall = TP / (TP + FN)
Con denominador 0 se informa 1.0 (no se afirmo/esperaba nada: vacuo).

El motor que corre cada caso se elige por `case.engine` a traves de
SCAN_ENGINES, para poder sumar motores despues sin tocar el runner. Hoy
solo "passive" (puro, offline, sin red ni base de datos)."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable

from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.passive.engine import run_passive_rules
from vulnforge.core.validation.corpus import LabeledCase


def _scan_passive(case: LabeledCase) -> set[str]:
    exchange = PassiveExchange(
        transaction_id=None,
        method=case.method,
        url=case.url,
        request_headers=case.request_headers,
        response_headers=case.response_headers,
        response_body=case.response_body,
        status_code=case.status_code,
        request_body=case.request_body,
    )
    return {f.rule_id for f in run_passive_rules(exchange)}


# engine -> funcion que devuelve los rule_id detectados para un caso.
# Punto de extension: agregar "active", "js", etc. (o una fuente viva en
# Docker) implementando la misma firma.
SCAN_ENGINES: dict[str, Callable[[LabeledCase], set[str]]] = {
    "passive": _scan_passive,
}


class UnknownEngineError(ValueError):
    """Un caso declara un engine para el que el harness no tiene adaptador."""


@dataclass
class CaseResult:
    case_id: str
    engine: str
    expected: set[str]
    actual: set[str]
    true_positives: set[str]
    false_negatives: set[str]
    false_positives: set[str]

    @property
    def passed(self) -> bool:
        return not self.false_negatives and not self.false_positives


@dataclass
class RuleMetrics:
    rule_id: str
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0


@dataclass
class ValidationReport:
    results: list[CaseResult] = field(default_factory=list)
    per_rule: dict[str, RuleMetrics] = field(default_factory=dict)

    @property
    def tp(self) -> int:
        return sum(len(r.true_positives) for r in self.results)

    @property
    def fp(self) -> int:
        return sum(len(r.false_positives) for r in self.results)

    @property
    def fn(self) -> int:
        return sum(len(r.false_negatives) for r in self.results)

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    @property
    def cases_passed(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failing_cases(self) -> list[CaseResult]:
        return [r for r in self.results if not r.passed]


def score_case(
    case_id: str,
    engine: str,
    expected,
    actual,
    forbidden=(),
    strict: bool = False,
    ignore: frozenset[str] = frozenset(),
) -> CaseResult:
    """Puntua un caso: compara lo detectado (actual) contra el
    ground-truth. Compartido por la fuente offline (corpus) y la fuente
    viva (objetivos en Docker), para que ambas produzcan exactamente el
    mismo tipo de resultado y metricas."""
    expected = set(expected)
    actual = set(actual)
    false_positives = set(forbidden) & actual
    if strict:
        false_positives |= (actual - expected - ignore)
    return CaseResult(
        case_id=case_id, engine=engine, expected=expected, actual=actual,
        true_positives=expected & actual, false_negatives=expected - actual,
        false_positives=false_positives,
    )


def aggregate(results: list[CaseResult]) -> ValidationReport:
    """Arma el informe (metricas por regla y globales) a partir de los
    CaseResult ya puntuados."""
    report = ValidationReport(results=list(results))
    rule_acc: dict[str, RuleMetrics] = defaultdict(lambda: RuleMetrics(rule_id=""))
    for r in results:
        for rid in r.true_positives:
            m = rule_acc[rid]; m.rule_id = rid; m.tp += 1
        for rid in r.false_negatives:
            m = rule_acc[rid]; m.rule_id = rid; m.fn += 1
        for rid in r.false_positives:
            m = rule_acc[rid]; m.rule_id = rid; m.fp += 1
    report.per_rule = dict(sorted(rule_acc.items()))
    return report


def run_validation(
    cases: list[LabeledCase],
    strict: bool = False,
    ignore: frozenset[str] = frozenset(),
) -> ValidationReport:
    results: list[CaseResult] = []
    for case in cases:
        scan = SCAN_ENGINES.get(case.engine)
        if scan is None:
            raise UnknownEngineError(
                f"caso '{case.id}': engine '{case.engine}' sin adaptador "
                f"(disponibles: {', '.join(sorted(SCAN_ENGINES))})"
            )
        actual = scan(case)
        results.append(
            score_case(case.id, case.engine, case.expected_rule_ids, actual,
                       case.forbidden_rule_ids, strict, ignore)
        )
    return aggregate(results)
