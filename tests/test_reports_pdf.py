"""Pruebas del exportador PDF (verifica que se genera un archivo PDF
real y no vacio, con y sin hallazgos ni reglas de alcance)."""
from __future__ import annotations

from pathlib import Path

from vulnforge.core.reports.generator import ReportData, ReportFinding, ScopeRuleSummary
from vulnforge.core.reports.pdf import write_pdf


def test_write_pdf_creates_valid_pdf_file(tmp_path: Path):
    report = ReportData(
        project_name="Demo PDF",
        generated_at="2026-01-01T00:00:00+00:00",
        scope_rules=[ScopeRuleSummary("allow", "x.test", "")],
        allow_private_targets=True,
        total_transactions_tested=2,
        severity_counts={"high": 1},
        confidence_counts={"confirmed": 1},
        findings=[
            ReportFinding(
                id=1, engine="active", rule_id="sqli-error-based", title="Posible SQLi",
                category="sql-injection", severity="high", confidence="confirmed",
                status="new", url="https://x.test/search?q=1", method="GET",
                evidence="error de sql", description="desc", recommendation="rec",
                analyst_notes="",
            )
        ],
    )

    out_path = tmp_path / "informe.pdf"
    result = write_pdf(report, out_path)

    assert result == out_path
    assert out_path.exists()
    assert out_path.stat().st_size > 500  # un PDF real, no un archivo vacio
    assert out_path.read_bytes().startswith(b"%PDF")


def test_write_pdf_handles_empty_findings_and_scope(tmp_path: Path):
    report = ReportData(
        project_name="Sin hallazgos",
        generated_at="2026-01-01T00:00:00+00:00",
        scope_rules=[],
        allow_private_targets=False,
        total_transactions_tested=0,
        severity_counts={},
        confidence_counts={},
        findings=[],
    )
    out_path = tmp_path / "vacio.pdf"
    write_pdf(report, out_path)
    assert out_path.exists()
    assert out_path.read_bytes().startswith(b"%PDF")


def _finding(severity: str, evidence: str = "e", status: str = "new", title: str = "t") -> ReportFinding:
    return ReportFinding(
        id=1, engine="active", rule_id="r", title=title, category="c", severity=severity,
        confidence="confirmed", status=status, url="https://x.test/?q=1", method="GET",
        evidence=evidence, description="d", recommendation="r", analyst_notes="",
    )


def _report(findings) -> ReportData:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return ReportData(
        project_name="p", generated_at="now", scope_rules=[], allow_private_targets=False,
        total_transactions_tested=1, severity_counts=counts, confidence_counts={}, findings=findings,
    )


def _all_paragraph_text(flowable) -> str:
    """Texto que reportlab va a imprimir realmente para una ficha (recorre
    las celdas de la tabla y las tablas anidadas)."""
    from reportlab.platypus import Paragraph, Table

    if isinstance(flowable, Paragraph):
        return "".join(frag.text for frag in flowable.frags)
    if isinstance(flowable, Table):
        return " ".join(_all_paragraph_text(cell) for row in flowable._cellvalues for cell in row)
    if isinstance(flowable, (list, tuple)):
        return " ".join(_all_paragraph_text(x) for x in flowable)
    return ""


def test_html_like_evidence_is_kept_verbatim_not_silently_dropped():
    # Regresion: el PDF interpretaba la evidencia como mini-HTML y un
    # payload XSS desaparecia del informe ('"><svg onload=x>' -> '">').
    from vulnforge.core.reports.pdf import _finding_card, _styles

    payload = '"><svg onload=vfxss123> y <script>alert(1)</script> y 3 < 5 & 6 > 2'
    card = _finding_card(_finding("high", evidence=payload, title="XSS en <q>"), 400, _styles())
    text = _all_paragraph_text(card)
    assert "<svg onload=vfxss123>" in text
    assert "<script>alert(1)</script>" in text
    assert "3 < 5 & 6 > 2" in text
    assert "XSS en <q>" in text


def test_overall_risk_is_the_highest_active_severity():
    from vulnforge.core.reports.pdf import overall_risk

    assert overall_risk(_report([_finding("low"), _finding("high"), _finding("medium")])) == "high"
    assert overall_risk(_report([])) is None


def test_overall_risk_ignores_findings_discarded_by_the_analyst():
    from vulnforge.core.reports.pdf import overall_risk

    report = _report([_finding("critical", status="false_positive"), _finding("low")])
    assert overall_risk(report) == "low"
    assert overall_risk(_report([_finding("critical", status="ignored")])) is None


def test_long_evidence_splits_across_pages_instead_of_failing(tmp_path: Path):
    # Una ficha con muchisima evidencia no debe romper el armado del PDF
    # (cada bloque de la ficha es su propia fila, y la tabla se parte).
    huge = "\n".join(f"linea {i}: " + "A" * 80 for i in range(400))
    out_path = tmp_path / "largo.pdf"
    write_pdf(_report([_finding("critical", evidence=huge)]), out_path)
    assert out_path.read_bytes().startswith(b"%PDF")


def test_limitations_text_no_longer_claims_implemented_rules_are_missing():
    from vulnforge.core.reports.generator import LIMITATIONS_TEXT

    assert "no implementados" not in LIMITATIONS_TEXT
    assert "almacenado" in LIMITATIONS_TEXT


def test_a_single_huge_line_without_newlines_also_splits(tmp_path: Path):
    out_path = tmp_path / "linea_gigante.pdf"
    write_pdf(_report([_finding("high", evidence="B" * 60_000)]), out_path)
    assert out_path.read_bytes().startswith(b"%PDF")


def test_evidence_chunks_keep_all_the_text():
    from vulnforge.core.reports.pdf import _evidence_chunks

    text = "\n".join(f"linea {i}" for i in range(500)) + "\n" + "Z" * 5000
    joined = "\n".join(_evidence_chunks(text))
    assert joined.replace("\n", "") == text.replace("\n", "")
    assert all(len(c) <= 1400 for c in _evidence_chunks(text))
