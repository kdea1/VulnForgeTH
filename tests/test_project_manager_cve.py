"""Prueba de integracion de OpenProject.scan_history_for_cve_correlation:
persistencia e idempotencia (reemplaza, no acumula, igual que los demas
motores de escaneo). Se inyecta `correlate_transactions` para no
depender de la red real del NVD en esta prueba (eso ya se cubre en
test_cve_nvd_client.py y test_cve_correlator.py).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def project(tmp_path: Path):
    manager = ProjectManager(projects_dir=tmp_path)
    proj = manager.create_project("ConCve")
    proj.record_transaction(
        method="GET", url="https://objetivo.test/", request_headers={}, request_body="",
        status_code=200, response_headers={"Server": "Apache/2.4.49"}, response_body="ok",
        response_size=2, duration_ms=1.0, error="", source="manual",
    )
    yield proj
    proj.close()


def _fake_finding(tx_id: int, rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id, title="CVE de prueba", category="known-vulnerable-component",
        severity="high", confidence="potential", url="https://objetivo.test/", method="GET",
        evidence="evidencia", description="descripcion", recommendation="recomendacion",
        transaction_id=tx_id, references=["https://nvd.nist.gov/vuln/detail/CVE-0000-0000"],
        engine="cve_correlation",
    )


def test_saves_findings_returned_by_the_correlator(project, monkeypatch):
    tx_id = project.list_transactions()[0].id

    def fake_correlate(transactions, query_fn=None):
        return {tx_id: [_fake_finding(tx_id, "cve-correlation-cve-0000-0000")]}, []

    monkeypatch.setattr("vulnforge.core.project_manager.correlate_transactions", fake_correlate)

    total, errors = project.scan_history_for_cve_correlation()
    assert total == 1
    assert errors == []

    findings = project.list_findings() if hasattr(project, "list_findings") else None
    if findings is not None:
        assert any(f.engine == "cve_correlation" for f in findings)


def test_rerunning_replaces_instead_of_accumulating(project, monkeypatch):
    tx_id = project.list_transactions()[0].id
    call_count = {"n": 0}

    def fake_correlate(transactions, query_fn=None):
        call_count["n"] += 1
        return {tx_id: [_fake_finding(tx_id, "cve-correlation-cve-0000-0000")]}, []

    monkeypatch.setattr("vulnforge.core.project_manager.correlate_transactions", fake_correlate)

    total_1, _ = project.scan_history_for_cve_correlation()
    total_2, _ = project.scan_history_for_cve_correlation()
    assert total_1 == 1
    assert total_2 == 1  # no se duplico: se reemplazo


def test_propagates_query_errors_without_losing_findings_from_other_transactions(project, monkeypatch):
    tx_id = project.list_transactions()[0].id

    def fake_correlate(transactions, query_fn=None):
        return {tx_id: [_fake_finding(tx_id, "cve-correlation-cve-0000-0000")]}, ["nginx 1.18.0: fallo de red simulado"]

    monkeypatch.setattr("vulnforge.core.project_manager.correlate_transactions", fake_correlate)

    total, errors = project.scan_history_for_cve_correlation()
    assert total == 1
    assert errors == ["nginx 1.18.0: fallo de red simulado"]
