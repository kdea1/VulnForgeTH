"""Pruebas de integracion: detectar y descartar en bloque ruido repetido
(reduccion de falsos positivos) sobre hallazgos reales guardados por el
escaner pasivo."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.models import FindingStatus
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("RuidoRepetido")
    yield proj
    proj.close()


def _record_stack_trace_transaction(project, path: str):
    return project.record_transaction(
        method="GET", url=f"https://objetivo.test{path}", request_headers={}, request_body="",
        status_code=500, response_headers={"Content-Type": "text/html"},
        response_body="<html>Fatal error: algo se rompio</html>", response_size=30, duration_ms=10.0,
        error="", source="proxy",
    )


def test_detect_noise_suspects_groups_identical_potential_findings_across_urls(project):
    for i in range(6):
        tx = _record_stack_trace_transaction(project, f"/pagina{i}")
        project.scan_transaction_passively(tx.id)

    groups = project.detect_noise_suspects()
    assert len(groups) == 1
    group = groups[0]
    assert group.rule_id == "stack-trace-exposed"
    assert group.count == 6
    assert len(group.affected_urls) == 6


def test_below_threshold_is_not_reported(project):
    for i in range(3):
        tx = _record_stack_trace_transaction(project, f"/pagina{i}")
        project.scan_transaction_passively(tx.id)

    assert project.detect_noise_suspects() == []


def test_bulk_set_finding_status_marks_the_whole_group_and_removes_it_from_future_suspects(project):
    for i in range(6):
        tx = _record_stack_trace_transaction(project, f"/pagina{i}")
        project.scan_transaction_passively(tx.id)

    group = project.detect_noise_suspects()[0]
    updated = project.bulk_set_finding_status(
        group.finding_ids, FindingStatus.FALSE_POSITIVE, "Descartado en bloque."
    )
    assert updated == 6

    findings = [f for f in project.list_findings() if f.rule_id == "stack-trace-exposed"]
    assert all(f.status == FindingStatus.FALSE_POSITIVE for f in findings)
    assert all(f.analyst_notes == "Descartado en bloque." for f in findings)

    # Ya revisados por el analista - no deberian sugerirse de nuevo.
    assert project.detect_noise_suspects() == []


def test_bulk_set_finding_status_with_empty_list_updates_nothing(project):
    assert project.bulk_set_finding_status([], FindingStatus.IGNORED) == 0


def test_a_single_confirmed_finding_among_the_group_does_not_block_the_rest(project):
    for i in range(6):
        tx = _record_stack_trace_transaction(project, f"/pagina{i}")
        project.scan_transaction_passively(tx.id)

    findings = [f for f in project.list_findings() if f.rule_id == "stack-trace-exposed"]
    project.set_finding_status(findings[0].id, FindingStatus.CONFIRMED_BY_ANALYST)

    groups = project.detect_noise_suspects()
    assert len(groups) == 1
    assert groups[0].count == 5
    assert findings[0].id not in groups[0].finding_ids
