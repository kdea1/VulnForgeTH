"""Pruebas del comparador de escaneos (core.reports.scan_diff)."""
from __future__ import annotations

from vulnforge.core.reports.generator import ReportFinding
from vulnforge.core.reports.scan_diff import compare_scans


def _finding(id_, rule_id, url, severity="low", method="GET"):
    return ReportFinding(
        id=id_, engine="passive", rule_id=rule_id, title="t", category="c",
        severity=severity, confidence="confirmed", status="new", url=url, method=method,
        evidence="e", description="d", recommendation="r", analyst_notes="",
    )


def test_identical_scans_yield_only_persistent():
    old = [_finding(1, "missing-csp", "https://x.test/a")]
    new = [_finding(2, "missing-csp", "https://x.test/a")]  # distinto id de DB, misma identidad estable
    diff = compare_scans(old, new)
    assert diff.summary == {"nuevos": 0, "corregidos": 0, "persistentes": 1, "cambios_de_severidad": 0}


def test_new_finding_not_in_old_scan():
    old = [_finding(1, "missing-csp", "https://x.test/a")]
    new = [_finding(1, "missing-csp", "https://x.test/a"), _finding(2, "reflected-xss", "https://x.test/b")]
    diff = compare_scans(old, new)
    assert len(diff.new_findings) == 1
    assert diff.new_findings[0].rule_id == "reflected-xss"


def test_fixed_finding_present_in_old_not_in_new():
    old = [_finding(1, "missing-csp", "https://x.test/a"), _finding(2, "reflected-xss", "https://x.test/b")]
    new = [_finding(1, "missing-csp", "https://x.test/a")]
    diff = compare_scans(old, new)
    assert len(diff.fixed_findings) == 1
    assert diff.fixed_findings[0].rule_id == "reflected-xss"


def test_severity_change_detected():
    old = [_finding(1, "cors-reflects-request-origin", "https://x.test/a", severity="medium")]
    new = [_finding(1, "cors-reflects-request-origin", "https://x.test/a", severity="high")]
    diff = compare_scans(old, new)
    assert len(diff.severity_changes) == 1
    old_f, new_f = diff.severity_changes[0]
    assert old_f.severity == "medium"
    assert new_f.severity == "high"


def test_query_string_differences_do_not_count_as_new():
    old = [_finding(1, "api-sensitive-json-key-exposed", "https://x.test/users?id=1")]
    new = [_finding(2, "api-sensitive-json-key-exposed", "https://x.test/users?id=2")]
    diff = compare_scans(old, new)
    assert diff.summary["persistentes"] == 1
    assert diff.summary["nuevos"] == 0


def test_empty_scans_yield_no_differences():
    diff = compare_scans([], [])
    assert diff.summary == {"nuevos": 0, "corregidos": 0, "persistentes": 0, "cambios_de_severidad": 0}
