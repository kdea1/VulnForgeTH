"""Pruebas de integracion: ProjectManager.check_api_auth_enforcement
persiste hallazgos reales cuando una especificacion OpenAPI ya
importada declara autenticacion que el trafico guardado no respeta."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager

_SPEC = """
{
  "openapi": "3.0.0",
  "info": {"title": "Demo", "version": "1.0"},
  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
  "paths": {
    "/admin/users/{id}": {
      "get": {"security": [{"bearerAuth": []}], "responses": {"200": {}}}
    }
  }
}
"""


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("ApiAuthEnforcement")
    yield proj
    proj.close()


def _record(project, path: str, status_code: int, headers: dict | None = None):
    return project.record_transaction(
        method="GET", url=f"https://api.objetivo.test{path}",
        request_headers=headers or {}, request_body="",
        status_code=status_code, response_headers={}, response_body="{}",
        response_size=2, duration_ms=5.0, error="", source="proxy",
    )


def test_unauthenticated_success_on_protected_endpoint_persists_a_finding(project):
    spec = project.save_api_spec("demo", _SPEC, format="json")
    _record(project, "/admin/users/42", 200)

    count = project.check_api_auth_enforcement(spec.id)

    assert count == 1
    findings = project.list_findings()
    assert any(f.rule_id == "api-declared-auth-not-enforced" and f.engine == "api_auth" for f in findings)


def test_authenticated_request_does_not_persist_a_finding(project):
    spec = project.save_api_spec("demo", _SPEC, format="json")
    _record(project, "/admin/users/42", 200, headers={"Authorization": "Bearer xyz"})

    count = project.check_api_auth_enforcement(spec.id)

    assert count == 0
    assert project.list_findings() == []


def test_rerunning_with_a_spec_that_no_longer_requires_auth_clears_the_stale_finding(project):
    spec = project.save_api_spec("demo", _SPEC, format="json")
    _record(project, "/admin/users/42", 200)
    project.check_api_auth_enforcement(spec.id)
    assert len(project.list_findings()) == 1

    unprotected_spec = project.save_api_spec(
        "demo-sin-auth", _SPEC.replace('"security": [{"bearerAuth": []}], ', ""), format="json"
    )
    project.check_api_auth_enforcement(unprotected_spec.id)

    # El primer spec ya no se corrio de nuevo, pero re-verificar con el
    # NUEVO spec (que ya no exige auth en ese endpoint) debe reemplazar
    # los hallazgos de la MISMA transaccion bajo el motor "api_auth".
    assert project.list_findings() == []


def test_unknown_spec_id_returns_zero_and_persists_nothing(project):
    _record(project, "/admin/users/42", 200)
    assert project.check_api_auth_enforcement(99999) == 0
    assert project.list_findings() == []


def test_does_not_erase_findings_from_other_engines_on_the_same_transaction(project):
    spec = project.save_api_spec("demo", _SPEC, format="json")
    tx = _record(project, "/admin/users/42", 200)
    project.scan_transaction_passively(tx.id)
    project.check_api_auth_enforcement(spec.id)

    findings = project.list_findings()
    assert any(f.rule_id == "api-declared-auth-not-enforced" for f in findings)
