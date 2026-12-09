"""Pruebas de integracion: la prueba de Session Fixation corrida desde
un proyecto real persiste un hallazgo cuando corresponde, exige
confirmacion explicita para metodos no idempotentes, y no pisa los
hallazgos de otros motores sobre la misma transaccion."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager


class _NoRotationLoginHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = b"Bienvenido"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _NoRotationLoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("SessionFixation", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_login_transaction(project, lab_server):
    port = lab_server.server_address[1]
    return project.record_transaction(
        method="POST", url=f"http://127.0.0.1:{port}/login",
        request_headers={"Cookie": "sessionid=pre-auth-fijo-123"}, request_body="user=admin&pass=x",
        status_code=200, response_headers={}, response_body="Bienvenido",
        response_size=10, duration_ms=5.0, error="", source="repeater",
    )


def test_mutating_method_requires_explicit_confirmation(project, lab_server):
    tx = _record_login_transaction(project, lab_server)
    result = project.run_session_fixation_probe(tx.id)
    assert result.ran is False
    assert "confirm" in result.note.lower() or "idempotente" in result.note.lower()
    assert project.list_findings() == []


def test_missing_session_rotation_persists_a_finding(project, lab_server):
    tx = _record_login_transaction(project, lab_server)
    result = project.run_session_fixation_probe(tx.id, confirm_mutating=True)

    assert result.session_fixation_suspected is True
    findings = project.list_findings()
    assert any(f.rule_id == "session-fixation-suspected" and f.engine == "session_fixation" for f in findings)
    finding = next(f for f in findings if f.rule_id == "session-fixation-suspected")
    assert finding.severity.value == "high"
    assert finding.confidence.value == "potential"


def test_running_other_engine_scan_does_not_erase_the_session_fixation_finding(project, lab_server):
    tx = _record_login_transaction(project, lab_server)
    project.run_session_fixation_probe(tx.id, confirm_mutating=True)
    assert any(f.rule_id == "session-fixation-suspected" for f in project.list_findings())

    project.scan_transaction_passively(tx.id)

    findings = project.list_findings()
    assert any(f.rule_id == "session-fixation-suspected" for f in findings)


def test_transaction_that_does_not_exist_returns_none(project):
    assert project.run_session_fixation_probe(99999) is None
