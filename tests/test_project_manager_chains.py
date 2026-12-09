"""Prueba de integracion de OpenProject.find_attack_chains contra
hallazgos REALES guardados (FindingRow de la base), no objetos de
prueba simples - para confirmar que el duck-typing de core.chains
funciona tambien con el modelo SQLAlchemy real (severidad como Enum,
no como str plano)."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def project(tmp_path: Path):
    manager = ProjectManager(projects_dir=tmp_path)
    proj = manager.create_project("ConCadenas")
    yield proj
    proj.close()


def _finding(rule_id: str, category: str, severity: str, url: str, engine: str = "active") -> Finding:
    return Finding(
        rule_id=rule_id, title=rule_id, category=category, severity=severity, confidence="high_confidence",
        url=url, method="GET", evidence="", description="", recommendation="", engine=engine,
    )


def test_detects_a_real_chain_from_saved_findings(project):
    project.record_standalone_finding(
        _finding("reflected-xss", "xss", "high", "http://objetivo.test/busqueda", engine="active")
    )
    project.record_standalone_finding(
        _finding("cookie-missing-httponly", "cookie-security", "medium", "http://objetivo.test/login", engine="passive")
    )

    chains = project.find_attack_chains()
    assert any(c.chain_id == "xss-to-session-hijack" for c in chains)
    chain = next(c for c in chains if c.chain_id == "xss-to-session-hijack")
    assert chain.host == "objetivo.test"
    # Los hallazgos devueltos son los FindingRow reales (severidad como
    # Enum de SQLAlchemy), no copias: confirmar que el duck-typing los
    # acepto igual que a los objetos de prueba simples.
    assert all(hasattr(f, "rule_id") for f in chain.findings)


def test_no_chain_with_only_unrelated_findings(project):
    project.record_standalone_finding(
        _finding("missing-hsts", "security-headers", "low", "http://objetivo.test/", engine="passive")
    )
    assert project.find_attack_chains() == []
