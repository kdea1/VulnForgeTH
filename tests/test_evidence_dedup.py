"""Pruebas de la agrupacion de hallazgos duplicados (core.evidence.dedup)."""
from __future__ import annotations

from dataclasses import dataclass

from vulnforge.core.evidence.dedup import group_findings, normalize_url_for_grouping


@dataclass
class _FakeFinding:
    id: int
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    url: str


def test_normalize_url_strips_query_string():
    assert normalize_url_for_grouping("https://x.test/users?id=1") == "https://x.test/users"
    assert normalize_url_for_grouping("https://x.test/users?id=2") == "https://x.test/users"


def test_groups_same_rule_across_different_urls():
    findings = [
        _FakeFinding(1, "missing-csp", "t", "c", "low", "confirmed", "https://x.test/a"),
        _FakeFinding(2, "missing-csp", "t", "c", "low", "confirmed", "https://x.test/b"),
        _FakeFinding(3, "missing-csp", "t", "c", "low", "confirmed", "https://x.test/c"),
    ]
    groups = group_findings(findings)
    assert len(groups) == 1
    assert groups[0].count == 3
    assert set(groups[0].affected_urls) == {"https://x.test/a", "https://x.test/b", "https://x.test/c"}
    assert groups[0].finding_ids == [1, 2, 3]


def test_different_rules_produce_different_groups():
    findings = [
        _FakeFinding(1, "missing-csp", "t1", "c", "low", "confirmed", "https://x.test/a"),
        _FakeFinding(2, "reflected-xss", "t2", "c", "high", "confirmed", "https://x.test/a"),
    ]
    groups = group_findings(findings)
    assert len(groups) == 2


def test_same_path_different_query_counts_once():
    findings = [
        _FakeFinding(1, "r", "t", "c", "low", "confirmed", "https://x.test/users?id=1"),
        _FakeFinding(2, "r", "t", "c", "low", "confirmed", "https://x.test/users?id=2"),
    ]
    groups = group_findings(findings)
    assert len(groups) == 1
    assert groups[0].count == 2
    assert groups[0].affected_urls == ["https://x.test/users"]


def test_groups_sorted_by_count_descending():
    findings = [
        _FakeFinding(1, "rare", "t", "c", "low", "confirmed", "https://x.test/a"),
        _FakeFinding(2, "common", "t", "c", "low", "confirmed", "https://x.test/a"),
        _FakeFinding(3, "common", "t", "c", "low", "confirmed", "https://x.test/b"),
        _FakeFinding(4, "common", "t", "c", "low", "confirmed", "https://x.test/c"),
    ]
    groups = group_findings(findings)
    assert groups[0].rule_id == "common"
    assert groups[0].count == 3


def test_empty_findings_yields_no_groups():
    assert group_findings([]) == []
