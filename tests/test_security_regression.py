"""Pruebas de integracion de Security Regression Intelligence: un
hallazgo marcado RESOLVED (reverificado sin exito) que vuelve a
aparecer en un re-escaneo posterior debe nacer como REGRESSED, no como
NEW, para que la regresion no se pierda silenciosamente."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.models import FindingStatus
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("RegresionDeSeguridad")
    yield proj
    proj.close()


def _record_insecure_transaction(project):
    return project.record_transaction(
        method="GET", url="https://objetivo.test/login", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html", "Set-Cookie": "session=abc"},
        response_body="<html><body>login</body></html>", response_size=30, duration_ms=10.0,
        error="", source="repeater",
    )


def test_finding_marked_resolved_and_reappearing_becomes_regressed(project):
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)
    finding = project.list_findings()[0]
    assert finding.status.value == "new"

    project.set_finding_status(finding.id, FindingStatus.RESOLVED, "Se agrego HttpOnly, ya no aparece.")

    # Re-escanear la MISMA transaccion con la MISMA respuesta insegura -
    # el hallazgo reaparece, pero ahora deberia nacer como REGRESSED.
    project.scan_transaction_passively(tx.id)

    regressed = [f for f in project.list_findings() if f.rule_id == finding.rule_id]
    assert len(regressed) == 1
    assert regressed[0].status.value == "regressed"
    assert "regres" in regressed[0].analyst_notes.lower()


def test_regression_survives_a_second_rescan_without_analyst_action(project):
    # Bug real: la segunda vez que se re-escanea (sin que el analista
    # toque nada), la fila YA esta en REGRESSED, no en RESOLVED - si el
    # chequeo solo mira RESOLVED, la regresion se pierde y nace NEW.
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)
    finding = project.list_findings()[0]
    project.set_finding_status(finding.id, FindingStatus.RESOLVED, "Se agrego HttpOnly, ya no aparece.")

    project.scan_transaction_passively(tx.id)
    first_rescan = next(f for f in project.list_findings() if f.rule_id == finding.rule_id)
    assert first_rescan.status.value == "regressed"

    project.scan_transaction_passively(tx.id)
    second_rescan = next(f for f in project.list_findings() if f.rule_id == finding.rule_id)
    assert second_rescan.status.value == "regressed"


def test_false_positive_reappearance_is_not_treated_as_a_regression(project):
    # Solo RESOLVED dispara la regresion - un falso positivo que
    # reaparece sigue siendo NEW (no es "algo que se corrigio y volvio").
    tx = _record_insecure_transaction(project)
    project.scan_transaction_passively(tx.id)
    finding = project.list_findings()[0]
    project.set_finding_status(finding.id, FindingStatus.FALSE_POSITIVE, "Nunca fue un problema real.")

    project.scan_transaction_passively(tx.id)

    reappeared = [f for f in project.list_findings() if f.rule_id == finding.rule_id]
    assert len(reappeared) == 1
    assert reappeared[0].status.value == "new"


def test_different_rule_id_on_the_same_transaction_is_not_flagged_as_regression(project):
    tx = _record_insecure_transaction(project)
    findings = project.scan_transaction_passively(tx.id)
    httponly_finding = next(f for f in project.list_findings() if f.rule_id == "cookie-missing-httponly")
    project.set_finding_status(httponly_finding.id, FindingStatus.RESOLVED)

    # Re-escanear produce los MISMOS rule_id (nada cambio en la
    # respuesta) - solo el que se marco RESOLVED debe salir REGRESSED,
    # los demas (ej. cookie-missing-samesite) deben seguir NEW.
    project.scan_transaction_passively(tx.id)

    by_rule = {f.rule_id: f for f in project.list_findings()}
    assert by_rule["cookie-missing-httponly"].status.value == "regressed"
    other_rule_ids = [rid for rid in by_rule if rid != "cookie-missing-httponly"]
    assert other_rule_ids  # la respuesta insegura dispara mas de una regla
    assert all(by_rule[rid].status.value == "new" for rid in other_rule_ids)
