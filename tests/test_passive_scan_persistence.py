"""Pruebas de integracion: escaneo pasivo persistido sobre un proyecto real."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("EscaneoPasivo")
    yield proj
    proj.close()


def _record_insecure_transaction(project):
    return project.record_transaction(
        method="GET",
        url="https://objetivo.test/login",
        request_headers={},
        request_body="",
        status_code=200,
        response_headers={"Content-Type": "text/html", "Set-Cookie": "session=abc"},
        response_body="<html><body>login</body></html>",
        response_size=30,
        duration_ms=10.0,
        error="",
        source="repeater",
    )


def test_scan_transaction_passively_persists_findings(project):
    tx = _record_insecure_transaction(project)
    findings = project.scan_transaction_passively(tx.id)
    assert len(findings) > 0

    stored = project.list_findings()
    assert len(stored) == len(findings)
    assert all(f.transaction_id == tx.id for f in stored)


def test_rescanning_replaces_old_findings_instead_of_duplicating(project):
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)
    first_count = len(project.list_findings())

    project.scan_transaction_passively(tx.id)
    second_count = len(project.list_findings())

    assert first_count == second_count  # no se duplican al re-escanear


def test_scan_history_passively_covers_all_transactions(project):
    _record_insecure_transaction(project)
    project.record_transaction(
        method="GET", url="https://objetivo.test/api", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "application/json"},
        response_body='{"ok": true}', response_size=12, duration_ms=5.0, error="", source="proxy",
    )

    total, errors = project.scan_history_passively()
    assert total > 0
    assert errors == []
    assert len(project.list_findings()) == total


def test_clean_transaction_yields_no_findings(project):
    tx = project.record_transaction(
        method="GET", url="https://objetivo.test/api", request_headers={}, request_body="",
        status_code=200,
        response_headers={
            "Content-Type": "application/json",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
        },
        response_body='{"ok": true}', response_size=12, duration_ms=5.0, error="", source="repeater",
    )
    findings = project.scan_transaction_passively(tx.id)
    assert findings == []
    assert project.list_findings() == []


def test_set_finding_status_updates_status_and_notes(project):
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)
    finding = project.list_findings()[0]
    assert finding.status.value == "new"
    assert finding.analyst_notes == ""

    from vulnforge.core.models import FindingStatus

    project.set_finding_status(finding.id, FindingStatus.FALSE_POSITIVE, "Es un placeholder, no un secreto real.")

    updated = next(f for f in project.list_findings() if f.id == finding.id)
    assert updated.status.value == "false_positive"
    assert updated.analyst_notes == "Es un placeholder, no un secreto real."


def test_set_finding_status_keeps_existing_notes_when_notes_is_none(project):
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)
    finding = project.list_findings()[0]

    from vulnforge.core.models import FindingStatus

    project.set_finding_status(finding.id, FindingStatus.CONFIRMED_BY_ANALYST, "primera nota")
    project.set_finding_status(finding.id, FindingStatus.IGNORED)  # notes=None -> no la pisa

    updated = next(f for f in project.list_findings() if f.id == finding.id)
    assert updated.status.value == "ignored"
    assert updated.analyst_notes == "primera nota"


def test_set_finding_status_ignores_unknown_id(project):
    from vulnforge.core.models import FindingStatus

    project.set_finding_status(999999, FindingStatus.IGNORED)  # no debe lanzar excepcion
