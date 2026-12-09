"""Pruebas de integracion: la prueba de condicion de carrera corrida
desde un proyecto real persiste un hallazgo cuando corresponde, exige
confirmacion explicita para metodos no idempotentes (igual que el
escaner activo con include_mutating_methods), y no pisa los hallazgos
de otros motores sobre la misma transaccion.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager


class _VulnerableCouponHandler(BaseHTTPRequestHandler):
    used = False
    state_lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        import time

        with type(self).state_lock:
            already_used = type(self).used
        if not already_used:
            time.sleep(0.05)
            with type(self).state_lock:
                type(self).used = True
            body, status = b"coupon redeemed", 200
        else:
            body, status = b"coupon already used", 409
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    _VulnerableCouponHandler.used = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableCouponHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("RaceCondition", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_coupon_transaction(project, lab_server):
    port = lab_server.server_address[1]
    return project.record_transaction(
        method="POST", url=f"http://127.0.0.1:{port}/redeem",
        request_headers={}, request_body="",
        status_code=200, response_headers={}, response_body="coupon redeemed",
        response_size=15, duration_ms=5.0, error="", source="repeater",
    )


def test_mutating_method_requires_explicit_confirmation(project, lab_server):
    tx = _record_coupon_transaction(project, lab_server)
    result = project.run_race_condition_probe(tx.id, concurrency=10)
    assert result.attempts == []
    assert "confirm" in result.note.lower() or "idempotente" in result.note.lower()
    assert project.list_findings() == []


def test_confirmed_race_condition_persists_a_finding(project, lab_server):
    tx = _record_coupon_transaction(project, lab_server)
    result = project.run_race_condition_probe(tx.id, concurrency=10, confirm_mutating=True)

    assert result.suspected_race_condition is True
    findings = project.list_findings()
    assert any(f.rule_id == "race-condition-suspected" and f.engine == "race_condition" for f in findings)
    race_finding = next(f for f in findings if f.rule_id == "race-condition-suspected")
    assert race_finding.severity.value == "high"
    assert race_finding.confidence.value == "potential"


def test_running_other_engine_scan_does_not_erase_the_race_finding(project, lab_server):
    tx = _record_coupon_transaction(project, lab_server)
    project.run_race_condition_probe(tx.id, concurrency=10, confirm_mutating=True)
    assert any(f.rule_id == "race-condition-suspected" for f in project.list_findings())

    project.scan_transaction_passively(tx.id)  # otro motor, misma transaccion

    findings = project.list_findings()
    assert any(f.rule_id == "race-condition-suspected" for f in findings)  # sigue ahi


def test_transaction_that_does_not_exist_returns_none(project):
    assert project.run_race_condition_probe(99999, concurrency=5) is None
