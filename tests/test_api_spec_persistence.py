"""Pruebas de integracion: especificaciones OpenAPI y hallazgos de API
persistidos sobre un proyecto real."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnforge.core.api.openapi_importer import OpenApiParseError
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding

VALID_SPEC = json.dumps(
    {
        "openapi": "3.0.0",
        "info": {"title": "API", "version": "1.0"},
        "paths": {"/users": {"get": {"responses": {"200": {}}}}},
    }
)


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("ApiSecurityTest")
    yield proj
    proj.close()


def test_save_and_list_api_spec(project):
    project.save_api_spec(name="mi_api.json", raw_content=VALID_SPEC, format="json")
    specs = project.list_api_specs()
    assert len(specs) == 1
    assert specs[0].name == "mi_api.json"


def test_save_invalid_spec_raises_and_does_not_persist(project):
    with pytest.raises(OpenApiParseError):
        project.save_api_spec(name="roto.json", raw_content="{ no valido", format="json")
    assert project.list_api_specs() == []


def test_delete_api_spec(project):
    spec = project.save_api_spec(name="mi_api.json", raw_content=VALID_SPEC, format="json")
    project.delete_api_spec(spec.id)
    assert project.list_api_specs() == []


def test_scan_history_for_api_findings_detects_sensitive_key(project):
    project.record_transaction(
        method="GET", url="https://x.test/api/user", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"password": "s3cr3t"}), response_size=20, duration_ms=5.0,
        error="", source="repeater",
    )
    total = project.scan_history_for_api_findings()
    assert total == 1
    findings = project.list_findings()
    assert len(findings) == 1
    assert findings[0].engine == "api"
    assert findings[0].rule_id == "api-sensitive-json-key-exposed"


def test_rescanning_api_findings_is_idempotent(project):
    project.record_transaction(
        method="GET", url="https://x.test/api/user", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"password": "s3cr3t"}), response_size=20, duration_ms=5.0,
        error="", source="repeater",
    )
    project.scan_history_for_api_findings()
    first_total = len(project.list_findings())
    project.scan_history_for_api_findings()
    second_total = len(project.list_findings())
    assert first_total == second_total


def test_record_standalone_finding_persists_without_replacing_others(project):
    project.record_transaction(
        method="GET", url="https://x.test/api/user", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"password": "s3cr3t"}), response_size=20, duration_ms=5.0,
        error="", source="repeater",
    )
    project.scan_history_for_api_findings()
    before = len(project.list_findings())

    standalone = Finding(
        rule_id="graphql-introspection-enabled", title="t", category="graphql",
        severity="informational", confidence="informative", url="https://x.test/graphql",
        method="POST", evidence="e", description="d", recommendation="r", engine="api",
    )
    project.record_standalone_finding(standalone)

    after = len(project.list_findings())
    assert after == before + 1
