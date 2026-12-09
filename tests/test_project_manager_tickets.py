"""Pruebas de OpenProject.create_ticket_for_finding / append_finding_note:
la orquestacion (que se guarde la nota solo si el ticket se creo bien),
sin llamar a la red real (se inyecta el resultado via monkeypatch sobre
core.integrations.tickets, igual que se hizo con la correlacion CVE)."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.integrations.tickets import TicketResult
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def project(tmp_path: Path):
    proj = ProjectManager(projects_dir=tmp_path).create_project("Tickets")
    proj.record_standalone_finding(Finding(
        rule_id="reflected-xss", title="XSS", category="xss", severity="high",
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    ))
    yield proj
    proj.close()


def test_append_finding_note_does_not_change_status(project):
    finding = project.list_findings()[0]
    project.append_finding_note(finding.id, "una nota cualquiera")
    refreshed = project.list_findings()[0]
    assert refreshed.status == finding.status
    assert "una nota cualquiera" in refreshed.analyst_notes


def test_successful_github_ticket_leaves_a_note(project, monkeypatch):
    import vulnforge.core.integrations.tickets as tickets_mod

    monkeypatch.setattr(
        tickets_mod, "create_github_issue",
        lambda repo, token, finding: TicketResult(url="https://github.com/o/r/issues/9", key="9"),
    )
    finding = project.list_findings()[0]
    result = project.create_ticket_for_finding(finding.id, "github", {"repo": "o/r", "token": "t"})
    assert result.ok
    refreshed = project.list_findings()[0]
    assert "https://github.com/o/r/issues/9" in refreshed.analyst_notes


def test_failed_ticket_does_not_leave_a_note(project, monkeypatch):
    import vulnforge.core.integrations.tickets as tickets_mod

    monkeypatch.setattr(
        tickets_mod, "create_jira_issue",
        lambda *a, **k: TicketResult(url="", key="", error="401: credenciales invalidas"),
    )
    finding = project.list_findings()[0]
    result = project.create_ticket_for_finding(
        finding.id, "jira", {"base_url": "https://x.atlassian.net", "email": "a@b.com",
                              "api_token": "t", "project_key": "SEC"},
    )
    assert not result.ok
    refreshed = project.list_findings()[0]
    assert (refreshed.analyst_notes or "") == ""


def test_unknown_service_raises():
    import tempfile

    proj = ProjectManager(projects_dir=Path(tempfile.mkdtemp())).create_project("x")
    proj.record_standalone_finding(Finding(
        rule_id="r", title="t", category="c", severity="low", confidence="confirmed",
        url="http://x.test/", method="GET", evidence="e", description="", recommendation="", engine="passive",
    ))
    finding_id = proj.list_findings()[0].id
    with pytest.raises(ValueError):
        proj.create_ticket_for_finding(finding_id, "gitlab", {})
    proj.close()


def test_missing_finding_returns_none(project):
    assert project.create_ticket_for_finding(999999, "github", {"repo": "o/r", "token": "t"}) is None
