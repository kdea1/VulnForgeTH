"""Pruebas de core.reports.generator.build_report contra un proyecto real."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.reports.generator import build_report


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("ReporteTest")
    proj.add_scope_rule("objetivo.test", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_insecure_transaction(project):
    return project.record_transaction(
        method="GET", url="https://objetivo.test/login", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html", "Set-Cookie": "session=abc"},
        response_body="<html></html>", response_size=10, duration_ms=5.0, error="", source="repeater",
    )


def test_build_report_includes_scope_and_counts(project):
    report = build_report(project)
    assert report.project_name == "ReporteTest"
    assert len(report.scope_rules) == 1
    assert report.scope_rules[0].host_pattern == "objetivo.test"
    assert report.total_transactions_tested == 0
    assert report.findings == []


def test_build_report_includes_findings_with_redacted_evidence(project):
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)

    report = build_report(project)
    assert len(report.findings) > 0
    assert report.total_transactions_tested == 1
    assert sum(report.severity_counts.values()) == len(report.findings)

    cookie_finding = next(f for f in report.findings if f.rule_id == "cookie-missing-secure")
    assert "abc" not in cookie_finding.evidence  # el valor de la cookie quedo redactado
