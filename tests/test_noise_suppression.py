"""Pruebas de core.triage.noise_suppression: agrupar hallazgos NEW no
confirmados que se repiten identicos en muchas URLs, para reduccion de
falsos positivos (bulk triage)."""
from __future__ import annotations

from dataclasses import dataclass

from vulnforge.core.triage.noise_suppression import detect_templated_noise


@dataclass
class _F:
    id: int
    rule_id: str = "missing-csp"
    evidence: str = "No se encontro la cabecera Content-Security-Policy."
    url: str = "https://app.objetivo.test/pagina"
    confidence: str = "potential"
    status: str = "new"


def test_group_below_threshold_is_not_reported():
    findings = [_F(id=i, url=f"https://a.test/p{i}") for i in range(4)]
    assert detect_templated_noise(findings, min_occurrences=5) == []


def test_group_at_or_above_threshold_is_reported_with_affected_urls():
    findings = [_F(id=i, url=f"https://a.test/p{i}") for i in range(6)]
    groups = detect_templated_noise(findings, min_occurrences=5)
    assert len(groups) == 1
    group = groups[0]
    assert group.rule_id == "missing-csp"
    assert group.count == 6
    assert len(group.affected_urls) == 6
    assert len(group.finding_ids) == 6


def test_confirmed_findings_are_never_suggested_as_noise():
    findings = [_F(id=i, url=f"https://a.test/p{i}", confidence="confirmed") for i in range(10)]
    assert detect_templated_noise(findings, min_occurrences=5) == []


def test_high_confidence_findings_are_never_suggested_as_noise():
    findings = [_F(id=i, url=f"https://a.test/p{i}", confidence="high_confidence") for i in range(10)]
    assert detect_templated_noise(findings, min_occurrences=5) == []


def test_already_reviewed_findings_are_not_suggested_again():
    # El analista ya decidio sobre estos (confirmado, falso positivo,
    # ignorado, resuelto) - no hace falta sugerirlos de nuevo.
    for status in ("confirmed_by_analyst", "false_positive", "ignored", "resolved"):
        findings = [_F(id=i, url=f"https://a.test/p{i}", status=status) for i in range(10)]
        assert detect_templated_noise(findings, min_occurrences=5) == [], status


def test_regressed_findings_are_suggested_just_like_new_ones():
    # REGRESSED lo asigna el sistema solo (igual que NEW) y el filtro
    # "Vigentes" de Vulnerabilidades lo trata como activo - debe ser
    # candidato a sugerencia de ruido igual que un hallazgo NEW.
    findings = [_F(id=i, url=f"https://a.test/p{i}", status="regressed") for i in range(6)]
    groups = detect_templated_noise(findings, min_occurrences=5)
    assert len(groups) == 1
    assert groups[0].count == 6


def test_different_evidence_text_does_not_group_together():
    findings = [_F(id=i, evidence=f"variante {i}", url=f"https://a.test/p{i}") for i in range(10)]
    assert detect_templated_noise(findings, min_occurrences=5) == []


def test_different_rule_id_with_same_evidence_does_not_group_together():
    findings = (
        [_F(id=i, rule_id="rule-a", url=f"https://a.test/p{i}") for i in range(5)]
        + [_F(id=100 + i, rule_id="rule-b", url=f"https://a.test/q{i}") for i in range(5)]
    )
    groups = detect_templated_noise(findings, min_occurrences=5)
    assert len(groups) == 2
    assert {g.rule_id for g in groups} == {"rule-a", "rule-b"}


def test_empty_evidence_is_never_grouped():
    findings = [_F(id=i, evidence="", url=f"https://a.test/p{i}") for i in range(10)]
    assert detect_templated_noise(findings, min_occurrences=5) == []


def test_groups_sorted_by_count_descending():
    findings = (
        [_F(id=i, rule_id="rule-small", url=f"https://a.test/s{i}") for i in range(5)]
        + [_F(id=100 + i, rule_id="rule-big", url=f"https://a.test/b{i}") for i in range(9)]
    )
    groups = detect_templated_noise(findings, min_occurrences=5)
    assert [g.rule_id for g in groups] == ["rule-big", "rule-small"]
