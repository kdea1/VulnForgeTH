"""Pruebas de OpenProject.get_cvss/set_cvss: guardar y leer el vector CVSS
3.1 de un hallazgo, persistencia entre reaperturas y los casos borde
(hallazgo inexistente, reemplazo de un vector ya guardado)."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.cvss import compute_base_score
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def project(tmp_path: Path):
    proj = ProjectManager(projects_dir=tmp_path).create_project("CVSS")
    proj.record_standalone_finding(Finding(
        rule_id="reflected-xss", title="XSS", category="xss", severity="high",
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    ))
    yield proj
    proj.close()


def test_new_finding_has_no_cvss_by_default(project):
    finding = project.list_findings()[0]
    assert project.get_cvss(finding.id) is None


def test_set_and_get_cvss(project):
    finding = project.list_findings()[0]
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert project.set_cvss(finding.id, vector) is True
    assert project.get_cvss(finding.id) == vector
    assert compute_base_score(project.get_cvss(finding.id)).score == 9.8


def test_set_cvss_replaces_the_previous_vector(project):
    finding = project.list_findings()[0]
    project.set_cvss(finding.id, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    project.set_cvss(finding.id, "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert project.get_cvss(finding.id) == "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"


def test_set_cvss_on_missing_finding_returns_false(project):
    assert project.set_cvss(99999, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is False


def test_get_cvss_on_missing_finding_returns_none(project):
    assert project.get_cvss(99999) is None


def test_cvss_survives_reopening_the_project(tmp_path):
    manager = ProjectManager(projects_dir=tmp_path)
    proj = manager.create_project("Persistente")
    proj.record_standalone_finding(Finding(
        rule_id="reflected-xss", title="XSS", category="xss", severity="high",
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    ))
    fid = proj.list_findings()[0].id
    proj.set_cvss(fid, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    path = proj.db.db_path
    proj.close()

    reopened = manager.open_project(path)
    fid2 = reopened.list_findings()[0].id
    assert reopened.get_cvss(fid2) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    reopened.close()
