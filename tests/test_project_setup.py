"""Pruebas de la logica del asistente de primer proyecto."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.project_setup import (
    InvalidTarget,
    build_plan,
    create_project_from_plan,
    looks_like_local_target,
    normalize_target,
    suggested_scope_patterns,
)


@pytest.mark.parametrize("raw,expected", [
    ("https://App.Ejemplo.com:8443/login?x=1", "app.ejemplo.com"),
    ("app.ejemplo.com", "app.ejemplo.com"),
    ("app.ejemplo.com:8080", "app.ejemplo.com"),
    ("  http://192.168.1.10/panel  ", "192.168.1.10"),
    ("localhost:5000", "localhost"),
    ("*.ejemplo.com", "*.ejemplo.com"),
])
def test_normalize_target_extracts_the_host(raw, expected):
    assert normalize_target(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "no es un host", "intranet"])
def test_normalize_target_rejects_invalid_input(raw):
    with pytest.raises(InvalidTarget):
        normalize_target(raw)


def test_local_targets_are_detected():
    for host in ("localhost", "127.0.0.1", "10.0.0.5", "192.168.1.10", "172.16.4.2", "api.localhost"):
        assert looks_like_local_target(host), host
    for host in ("app.ejemplo.com", "8.8.8.8", "*.ejemplo.com"):
        assert not looks_like_local_target(host), host


def test_scope_patterns():
    assert suggested_scope_patterns("app.ejemplo.com", include_subdomains=False) == ["app.ejemplo.com"]
    assert suggested_scope_patterns("ejemplo.com", include_subdomains=True) == ["ejemplo.com", "*.ejemplo.com"]
    # Para IPs y localhost no existen subdominios.
    assert suggested_scope_patterns("192.168.1.10", include_subdomains=True) == ["192.168.1.10"]
    assert suggested_scope_patterns("*.ejemplo.com", include_subdomains=False) == ["ejemplo.com", "*.ejemplo.com"]


def test_build_plan_requires_a_name():
    with pytest.raises(ValueError):
        build_plan("  ", "app.ejemplo.com", False, False)


def test_created_project_actually_allows_its_target_and_nothing_else(tmp_path: Path):
    manager = ProjectManager(projects_dir=tmp_path)
    plan = build_plan("Cliente X", "https://ejemplo.com/inicio", include_subdomains=True, lab_mode=False)
    project = create_project_from_plan(manager, plan)
    scope = project.scope_manager()
    assert scope.check("https://ejemplo.com/login").allowed
    assert scope.check("https://api.ejemplo.com/v1").allowed
    assert not scope.check("https://otro-sitio.com/").allowed
    project.close()


def test_local_lab_project_can_reach_loopback(tmp_path: Path):
    manager = ProjectManager(projects_dir=tmp_path)
    plan = build_plan("Lab", "http://127.0.0.1:5000/", include_subdomains=False, lab_mode=True)
    project = create_project_from_plan(manager, plan)
    assert project.scope_manager().check("http://127.0.0.1:5000/login").allowed
    project.close()


def test_local_target_without_lab_mode_stays_blocked(tmp_path: Path):
    # El asistente lo sugiere, pero si el usuario no lo acepta, el bloqueo
    # de redes privadas del ScopeManager sigue vigente (no se relaja solo).
    manager = ProjectManager(projects_dir=tmp_path)
    plan = build_plan("Lab sin modo", "127.0.0.1", include_subdomains=False, lab_mode=False)
    project = create_project_from_plan(manager, plan)
    assert not project.scope_manager().check("http://127.0.0.1/").allowed
    project.close()
