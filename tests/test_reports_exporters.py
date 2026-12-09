"""Pruebas de los exportadores de informes (JSON/CSV/HTML/SARIF)."""
from __future__ import annotations

import csv
import io
import json

from vulnforge.core.reports import exporters
from vulnforge.core.reports.generator import ReportData, ReportFinding, ScopeRuleSummary


def _sample_report() -> ReportData:
    return ReportData(
        project_name="Demo",
        generated_at="2026-01-01T00:00:00+00:00",
        scope_rules=[ScopeRuleSummary("allow", "x.test", "")],
        allow_private_targets=False,
        total_transactions_tested=3,
        severity_counts={"high": 1, "low": 2},
        confidence_counts={"confirmed": 3},
        findings=[
            ReportFinding(
                id=1, engine="passive", rule_id="missing-csp", title="Falta CSP",
                category="security-headers", severity="low", confidence="confirmed",
                status="new", url="https://x.test/a", method="GET", evidence="No CSP",
                description="desc", recommendation="rec", analyst_notes="",
            ),
            ReportFinding(
                id=2, engine="active", rule_id="sqli-error-based", title="Posible SQLi",
                category="sql-injection", severity="high", confidence="high_confidence",
                status="confirmed_by_analyst", url="https://x.test/search?q=1", method="GET",
                evidence="error sql", description="desc2", recommendation="rec2",
                analyst_notes="Confirmado en demo",
            ),
        ],
    )


def test_to_json_roundtrip_via_from_json():
    report = _sample_report()
    text = exporters.to_json(report)
    restored = exporters.from_json(text)
    assert restored.project_name == report.project_name
    assert len(restored.findings) == 2
    assert restored.findings[1].rule_id == "sqli-error-based"
    assert restored.findings[1].analyst_notes == "Confirmado en demo"


def test_to_csv_has_header_and_one_row_per_finding():
    report = _sample_report()
    text = exporters.to_csv(report)
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][0] == "id"
    assert len(rows) == 3  # header + 2 findings
    assert rows[1][6] == "Falta CSP" or rows[2][6] == "Falta CSP"


def test_to_html_contains_project_name_and_findings():
    report = _sample_report()
    html_text = exporters.to_html(report)
    assert "Demo" in html_text
    assert "Falta CSP" in html_text
    assert "Posible SQLi" in html_text
    assert "<html" in html_text.lower()


def test_to_html_escapes_html_in_evidence():
    report = _sample_report()
    report.findings[0].evidence = '<script>alert(1)</script>'
    html_text = exporters.to_html(report)
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;" in html_text


def test_empty_report_renders_without_findings_message():
    report = _sample_report()
    report.findings = []
    html_text = exporters.to_html(report)
    assert "No se registraron hallazgos" in html_text


# --- SARIF (exportacion a CI/CD, GitHub Code Scanning) -----------------
def test_to_sarif_produces_valid_json_with_the_right_schema():
    report = _sample_report()
    sarif = json.loads(exporters.to_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == exporters.SARIF_SCHEMA_URI
    assert len(sarif["runs"]) == 1
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "VulnForgeTH"


def test_to_sarif_has_one_rule_per_unique_rule_id():
    report = _sample_report()
    sarif = json.loads(exporters.to_sarif(report))
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 2  # missing-csp y sqli-error-based
    rule_ids = {r["id"] for r in rules}
    assert rule_ids == {"missing-csp", "sqli-error-based"}


def test_to_sarif_has_one_result_per_finding_with_correct_level_and_location():
    report = _sample_report()
    sarif = json.loads(exporters.to_sarif(report))
    results = sarif["runs"][0]["results"]
    assert len(results) == 2

    sqli_result = next(r for r in results if r["ruleId"] == "sqli-error-based")
    assert sqli_result["level"] == "error"  # severidad "high" -> error
    assert sqli_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://x.test/search?q=1"
    assert sqli_result["message"]["text"] == "error sql"

    csp_result = next(r for r in results if r["ruleId"] == "missing-csp")
    assert csp_result["level"] == "note"  # severidad "low" -> note


def test_to_sarif_repeated_rule_ids_share_a_single_rule_definition():
    report = _sample_report()
    report.findings.append(
        ReportFinding(
            id=3, engine="active", rule_id="sqli-error-based", title="Posible SQLi (otro parametro)",
            category="sql-injection", severity="high", confidence="high_confidence",
            status="new", url="https://x.test/search?other=1", method="GET", evidence="error sql 2",
            description="desc3", recommendation="rec3", analyst_notes="",
        )
    )
    sarif = json.loads(exporters.to_sarif(report))
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    sqli_rules = [r for r in rules if r["id"] == "sqli-error-based"]
    assert len(sqli_rules) == 1  # una sola definicion, aunque hay 2 resultados con ese rule_id
    results = sarif["runs"][0]["results"]
    assert sum(1 for r in results if r["ruleId"] == "sqli-error-based") == 2


def test_to_sarif_on_an_empty_report_has_no_rules_or_results():
    report = _sample_report()
    report.findings = []
    sarif = json.loads(exporters.to_sarif(report))
    assert sarif["runs"][0]["tool"]["driver"]["rules"] == []
    assert sarif["runs"][0]["results"] == []
