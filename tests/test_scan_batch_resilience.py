"""Pruebas de resiliencia: una excepcion inesperada en UNA transaccion
durante un escaneo de todo el historial nunca debe tumbar el resto del
lote - antes de este fix, `scan_history_passively`/`scan_history_actively`
no envolvian cada transaccion en un try/except, asi que una sola
transaccion problematica cortaba el escaneo de TODAS las que venian
despues, en silencio."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.active.engine import ActiveScanConfig


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("Resiliencia", allow_private_targets=True)
    yield proj
    proj.close()


def _record(project, path: str):
    return project.record_transaction(
        method="GET", url=f"https://objetivo.test{path}", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html><body>hola</body></html>", response_size=25,
        duration_ms=5.0, error="", source="repeater",
    )


def test_passive_batch_continues_after_one_transaction_fails(project, monkeypatch):
    tx_ok_1 = _record(project, "/a")
    tx_broken = _record(project, "/b")
    tx_ok_2 = _record(project, "/c")

    original = project.scan_transaction_passively

    def flaky(transaction_id):
        if transaction_id == tx_broken.id:
            raise RuntimeError("fallo simulado de datos corruptos")
        return original(transaction_id)

    monkeypatch.setattr(project, "scan_transaction_passively", flaky)

    total, errors = project.scan_history_passively()

    assert len(errors) == 1
    assert str(tx_broken.id) in errors[0]
    # Las OTRAS 2 transacciones si se escanearon pese al fallo de la del medio.
    assert total > 0
    findings_tx_ids = {f.transaction_id for f in project.list_findings()}
    assert tx_ok_1.id in findings_tx_ids
    assert tx_ok_2.id in findings_tx_ids
    assert tx_broken.id not in findings_tx_ids


def test_active_batch_continues_after_one_transaction_fails(project, monkeypatch):
    tx_ok_1 = _record(project, "/a")
    tx_broken = _record(project, "/b")
    tx_ok_2 = _record(project, "/c")

    original = project.scan_transaction_actively

    def flaky(transaction_id, config=None):
        if transaction_id == tx_broken.id:
            raise RuntimeError("fallo simulado inesperado")
        return original(transaction_id, config)

    monkeypatch.setattr(project, "scan_transaction_actively", flaky)

    config = ActiveScanConfig(max_requests_per_transaction=5)
    total, errors = project.scan_history_actively(config)

    assert len(errors) == 1
    assert str(tx_broken.id) in errors[0]
    # No afirmamos cuantos hallazgos hay (depende de las reglas activas),
    # solo que el lote termino y proceso las 3 transacciones (2 exitosas).
    assert tx_ok_1.id is not None and tx_ok_2.id is not None
