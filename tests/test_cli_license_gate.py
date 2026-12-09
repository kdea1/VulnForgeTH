"""Prueba de que `vulnforge.cli monitor` (funcion Pro) se niega a
correr sin una licencia activa, y corre normalmente con una."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.cli import main
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def projects_dir(tmp_path) -> Path:
    d = tmp_path / "projects"
    d.mkdir()
    return d


def _make_project(projects_dir: Path) -> Path:
    main(["init-project", "monitoreado", "--dir", str(projects_dir)])
    project_path = projects_dir / "monitoreado.vfproj"
    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    project.record_transaction(
        method="GET", url="http://objetivo.test/", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html><body>hola</body></html>", response_size=30, duration_ms=5,
        source="manual",
    )
    return project_path


def test_monitor_without_license_is_refused(projects_dir, monkeypatch):
    import vulnforge.core.licensing.store as license_store

    monkeypatch.setattr(license_store, "is_pro_unlocked", lambda *a, **k: False)
    project_path = _make_project(projects_dir)

    rc = main(["monitor", str(project_path), "--passive"])
    assert rc == 3


def test_monitor_with_license_runs_normally(projects_dir, monkeypatch):
    import vulnforge.core.licensing.store as license_store

    monkeypatch.setattr(license_store, "is_pro_unlocked", lambda *a, **k: True)
    project_path = _make_project(projects_dir)

    rc = main(["monitor", str(project_path), "--passive"])
    assert rc == 0  # primera corrida: solo guarda la base, sin hallazgos nuevos que comparar
