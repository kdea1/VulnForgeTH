"""Pruebas de record_scan_snapshot/list_scan_snapshots: la tendencia
entre MAS de dos escaneos (el comparador de informes de scan_diff.py
solo compara de a dos a la vez)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def project(tmp_path: Path):
    proj = ProjectManager(projects_dir=tmp_path).create_project("Tendencia")
    yield proj
    proj.close()


def _add_finding(project, severity="high"):
    project.record_standalone_finding(Finding(
        rule_id="reflected-xss", title="XSS", category="xss", severity=severity,
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    ))


def test_snapshot_with_no_findings_has_empty_counts(project):
    snapshot = project.record_scan_snapshot()
    assert json.loads(snapshot.severity_counts_json) == {}
    assert snapshot.total_findings == 0


def test_snapshot_captures_the_current_severity_breakdown(project):
    _add_finding(project, "high")
    _add_finding(project, "high")
    _add_finding(project, "low")
    snapshot = project.record_scan_snapshot()
    assert json.loads(snapshot.severity_counts_json) == {"high": 2, "low": 1}
    assert snapshot.total_findings == 3


def test_list_scan_snapshots_returns_them_in_chronological_order(project):
    _add_finding(project, "low")
    first = project.record_scan_snapshot()
    _add_finding(project, "critical")
    second = project.record_scan_snapshot()

    snapshots = project.list_scan_snapshots()
    assert [s.id for s in snapshots] == [first.id, second.id]
    assert json.loads(snapshots[0].severity_counts_json) == {"low": 1}
    assert json.loads(snapshots[1].severity_counts_json) == {"low": 1, "critical": 1}


def test_snapshots_are_scoped_to_their_own_project(tmp_path):
    manager = ProjectManager(projects_dir=tmp_path)
    proj_a = manager.create_project("A")
    proj_b = manager.create_project("B")
    _add_finding(proj_a, "critical")
    proj_a.record_scan_snapshot()
    proj_b.record_scan_snapshot()

    assert len(proj_a.list_scan_snapshots()) == 1
    assert len(proj_b.list_scan_snapshots()) == 1
    assert json.loads(proj_b.list_scan_snapshots()[0].severity_counts_json) == {}
    proj_a.close()
    proj_b.close()


def test_snapshots_survive_reopening_the_project(tmp_path):
    manager = ProjectManager(projects_dir=tmp_path)
    proj = manager.create_project("Persistente")
    _add_finding(proj, "medium")
    proj.record_scan_snapshot()
    path = proj.db.db_path
    proj.close()

    reopened = manager.open_project(path)
    assert len(reopened.list_scan_snapshots()) == 1
    reopened.close()
