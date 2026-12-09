"""Pruebas de persistencia de perfiles de autenticacion sobre un
proyecto real."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("AuthTest")
    yield proj
    proj.close()


def test_add_and_list_auth_profile(project):
    project.add_auth_profile(
        name="Admin", role_label="administrador", auth_type="bearer",
        headers={"Authorization": "Bearer admin-token"},
    )
    profiles = project.list_auth_profiles()
    assert len(profiles) == 1
    assert profiles[0].name == "Admin"
    assert profiles[0].headers == {"Authorization": "Bearer admin-token"}


def test_delete_auth_profile(project):
    profile = project.add_auth_profile(
        name="Usuario", role_label="normal", auth_type="cookie", headers={"Cookie": "session=abc"}
    )
    project.delete_auth_profile(profile.id)
    assert project.list_auth_profiles() == []


def test_multiple_profiles_preserve_order(project):
    project.add_auth_profile(name="A", role_label="", auth_type="none", headers={})
    project.add_auth_profile(name="B", role_label="", auth_type="none", headers={})
    names = [p.name for p in project.list_auth_profiles()]
    assert names == ["A", "B"]
