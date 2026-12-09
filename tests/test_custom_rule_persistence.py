"""Pruebas de integracion: reglas personalizadas persistidas y
escaneadas sobre un proyecto real."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.extensions.rule_spec import validate_custom_rule_data
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("ExtensionesTest")
    yield proj
    proj.close()


def test_add_list_and_delete_custom_rule(project):
    spec = validate_custom_rule_data(
        {"name": "Falta X-Interno", "match_type": "header_missing", "match_target": "X-Interno"}
    )
    rule = project.add_custom_rule(spec)
    assert len(project.list_custom_rules()) == 1

    project.delete_custom_rule(rule.id)
    assert project.list_custom_rules() == []


def test_set_custom_rule_enabled_toggles_flag(project):
    spec = validate_custom_rule_data(
        {"name": "r", "match_type": "header_missing", "match_target": "X-A"}
    )
    rule = project.add_custom_rule(spec)
    assert rule.enabled is True

    project.set_custom_rule_enabled(rule.id, False)
    updated = project.list_custom_rules()[0]
    assert updated.enabled is False


def test_scan_history_custom_rules_detects_findings(project):
    project.record_transaction(
        method="GET", url="https://x.test/", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"}, response_body="",
        response_size=0, duration_ms=1.0, error="", source="repeater",
    )
    spec = validate_custom_rule_data(
        {"name": "Falta X-Interno", "match_type": "header_missing", "match_target": "X-Interno"}
    )
    project.add_custom_rule(spec)

    total = project.scan_history_custom_rules()
    assert total == 1
    findings = project.list_findings()
    assert len(findings) == 1
    assert findings[0].engine == "custom"


def test_disabled_rule_is_not_applied_during_scan(project):
    project.record_transaction(
        method="GET", url="https://x.test/", request_headers={}, request_body="",
        status_code=200, response_headers={}, response_body="",
        response_size=0, duration_ms=1.0, error="", source="repeater",
    )
    spec = validate_custom_rule_data(
        {"name": "r", "match_type": "header_missing", "match_target": "X-A", "enabled": False}
    )
    project.add_custom_rule(spec)
    total = project.scan_history_custom_rules()
    assert total == 0


def test_custom_scan_does_not_remove_passive_findings(project):
    tx = project.record_transaction(
        method="GET", url="https://x.test/", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html", "Set-Cookie": "s=1"},
        response_body="<html></html>", response_size=10, duration_ms=1.0, error="", source="repeater",
    )
    project.scan_transaction_passively(tx.id)
    passive_count = len(project.list_findings())
    assert passive_count > 0

    spec = validate_custom_rule_data(
        {"name": "r", "match_type": "header_missing", "match_target": "X-Interno"}
    )
    project.add_custom_rule(spec)
    project.scan_transaction_custom_rules(tx.id)

    total = project.list_findings()
    assert len(total) == passive_count + 1
    assert any(f.engine == "passive" for f in total)
    assert any(f.engine == "custom" for f in total)


def test_request_body_regex_rule_sees_the_real_request_body(project):
    tx = project.record_transaction(
        method="POST", url="https://x.test/checkout", request_headers={},
        request_body='{"debug_mode": true}',
        status_code=200, response_headers={}, response_body="",
        response_size=0, duration_ms=1.0, error="", source="repeater",
    )
    spec = validate_custom_rule_data(
        {"name": "debug_mode activo", "match_type": "request_body_regex", "pattern": r'"debug_mode":\s*true'}
    )
    project.add_custom_rule(spec)
    project.scan_transaction_custom_rules(tx.id)

    findings = project.list_findings()
    assert len(findings) == 1
    assert "debug_mode" in findings[0].evidence


def test_rescanning_custom_rules_is_idempotent(project):
    tx = project.record_transaction(
        method="GET", url="https://x.test/", request_headers={}, request_body="",
        status_code=200, response_headers={}, response_body="",
        response_size=0, duration_ms=1.0, error="", source="repeater",
    )
    spec = validate_custom_rule_data(
        {"name": "r", "match_type": "header_missing", "match_target": "X-A"}
    )
    project.add_custom_rule(spec)
    project.scan_transaction_custom_rules(tx.id)
    first = len(project.list_findings())
    project.scan_transaction_custom_rules(tx.id)
    second = len(project.list_findings())
    assert first == second
