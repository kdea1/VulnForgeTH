"""Pruebas de creacion/apertura de proyectos y persistencia basica."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def project_manager(tmp_path: Path) -> ProjectManager:
    return ProjectManager(projects_dir=tmp_path)


def test_create_project_creates_file(project_manager: ProjectManager, tmp_path: Path):
    project = project_manager.create_project("Mi Laboratorio", allow_private_targets=True)
    assert project.model.name == "Mi Laboratorio"
    assert (tmp_path / "Mi_Laboratorio.vfproj").exists()
    project.close()


def test_create_duplicate_project_fails(project_manager: ProjectManager):
    project_manager.create_project("Duplicado").close()
    with pytest.raises(FileExistsError):
        project_manager.create_project("Duplicado")


def test_open_project_roundtrip(project_manager: ProjectManager, tmp_path: Path):
    created = project_manager.create_project("Reabrir")
    created.add_scope_rule("objetivo.test", ScopeRuleType.ALLOW)
    created.close()

    reopened = project_manager.open_project(tmp_path / "Reabrir.vfproj")
    rules = reopened.list_scope_rules()
    assert len(rules) == 1
    assert rules[0].host_pattern == "objetivo.test"
    reopened.close()


def test_record_and_list_transactions(project_manager: ProjectManager):
    project = project_manager.create_project("ConHistorial")
    project.record_transaction(
        method="GET",
        url="https://objetivo.test/",
        request_headers={},
        request_body="",
        status_code=200,
        response_headers={},
        response_body="ok",
        response_size=2,
        duration_ms=15.0,
        error="",
        source="manual",
    )
    transactions = project.list_transactions()
    assert len(transactions) == 1
    assert transactions[0].status_code == 200
    project.close()


def test_list_projects_reflects_disk(project_manager: ProjectManager):
    project_manager.create_project("Alpha").close()
    project_manager.create_project("Beta").close()
    names = {summary.display_name for summary in project_manager.list_projects()}
    assert names == {"Alpha", "Beta"}


def test_set_allow_private_targets_updates_existing_project(project_manager: ProjectManager):
    project = project_manager.create_project("SinLab", allow_private_targets=False)
    assert project.model.allow_private_targets is False

    project.set_allow_private_targets(True)
    assert project.model.allow_private_targets is True

    # El ScopeManager construido despues del cambio debe reflejarlo de inmediato.
    project.add_scope_rule("127.0.0.1")
    decision = project.scope_manager().check("http://127.0.0.1:5000/x")
    assert decision.allowed is True

    project.set_allow_private_targets(False)
    decision2 = project.scope_manager().check("http://127.0.0.1:5000/x")
    assert decision2.allowed is False
    project.close()
