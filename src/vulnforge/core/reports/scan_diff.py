"""Comparador de escaneos (seccion 14): compara dos informes exportados
en momentos distintos (ej. antes/despues de una correccion) y clasifica
cada hallazgo como nuevo, corregido o persistente.

Los hallazgos se correlacionan por un identificador ESTABLE
(rule_id + metodo + URL normalizada sin query string), no por el titulo
ni por el id numerico de la base de datos (que cambia entre escaneos).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from vulnforge.core.evidence.dedup import normalize_url_for_grouping
from vulnforge.core.reports.generator import ReportFinding


def _stable_key(finding: ReportFinding) -> tuple[str, str, str]:
    return (finding.rule_id, finding.method, normalize_url_for_grouping(finding.url))


@dataclass
class ScanDiff:
    new_findings: list[ReportFinding] = field(default_factory=list)
    fixed_findings: list[ReportFinding] = field(default_factory=list)
    persistent_findings: list[ReportFinding] = field(default_factory=list)
    severity_changes: list[tuple[ReportFinding, ReportFinding]] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        return {
            "nuevos": len(self.new_findings),
            "corregidos": len(self.fixed_findings),
            "persistentes": len(self.persistent_findings),
            "cambios_de_severidad": len(self.severity_changes),
        }


def compare_scans(old_findings: list[ReportFinding], new_findings: list[ReportFinding]) -> ScanDiff:
    old_by_key = {_stable_key(f): f for f in old_findings}
    new_by_key = {_stable_key(f): f for f in new_findings}

    diff = ScanDiff()

    for key, new_finding in new_by_key.items():
        old_finding = old_by_key.get(key)
        if old_finding is None:
            diff.new_findings.append(new_finding)
        elif old_finding.severity != new_finding.severity:
            diff.severity_changes.append((old_finding, new_finding))
        else:
            diff.persistent_findings.append(new_finding)

    for key, old_finding in old_by_key.items():
        if key not in new_by_key:
            diff.fixed_findings.append(old_finding)

    return diff
