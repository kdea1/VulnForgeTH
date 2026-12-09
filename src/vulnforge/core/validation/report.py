"""Render de texto del informe de validacion, para consola y para CI."""
from __future__ import annotations

from vulnforge.core.validation.runner import ValidationReport


def _pct(value: float) -> str:
    return f"{value * 100:5.1f}%"


def render_report(report: ValidationReport) -> str:
    lines: list[str] = []
    total = len(report.results)
    lines.append("=== Validacion de motores (ground-truth) ===")
    lines.append(
        f"Casos: {total}  |  OK: {report.cases_passed}  |  con fallas: {len(report.failing_cases)}"
    )
    lines.append(
        f"TP={report.tp}  FP={report.fp}  FN={report.fn}  |  "
        f"precision={_pct(report.precision)}  recall={_pct(report.recall)}  f1={_pct(report.f1)}"
    )

    if report.per_rule:
        lines.append("")
        lines.append("Por regla:")
        lines.append(f"  {'rule_id':40s} {'TP':>4} {'FP':>4} {'FN':>4}  {'prec':>6} {'recall':>6}")
        for rid, m in report.per_rule.items():
            lines.append(
                f"  {rid:40s} {m.tp:>4} {m.fp:>4} {m.fn:>4}  {_pct(m.precision):>6} {_pct(m.recall):>6}"
            )

    failing = report.failing_cases
    if failing:
        lines.append("")
        lines.append("Casos con fallas:")
        for r in failing:
            if r.false_negatives:
                lines.append(f"  [{r.case_id}] FN (no detectado): {', '.join(sorted(r.false_negatives))}")
            if r.false_positives:
                lines.append(f"  [{r.case_id}] FP (ruido): {', '.join(sorted(r.false_positives))}")

    return "\n".join(lines)
