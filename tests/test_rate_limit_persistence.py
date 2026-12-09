"""Pruebas de integracion: la prueba de rate limiting corrida desde un
proyecto real persiste un hallazgo cuando corresponde (ausencia de
proteccion), exige confirmacion explicita para metodos no
idempotentes, y no pisa los hallazgos de otros motores sobre la misma
transaccion.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager


class _UnthrottledLoginHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = b"invalid credentials"
        self.send_response(401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SoftBlockLoginHandler(BaseHTTPRequestHandler):
    attempt_count = 0
    lock = threading.Lock()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        with type(self).lock:
            type(self).attempt_count += 1
            count = type(self).attempt_count
        time.sleep(count * 0.05)
        body = b"invalid credentials"
        self.send_response(401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UnthrottledLoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def soft_block_lab_server():
    _SoftBlockLoginHandler.attempt_count = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SoftBlockLoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("RateLimit", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_login_transaction(project, lab_server):
    port = lab_server.server_address[1]
    return project.record_transaction(
        method="POST", url=f"http://127.0.0.1:{port}/login",
        request_headers={}, request_body="user=admin&pass=x",
        status_code=401, response_headers={}, response_body="invalid credentials",
        response_size=19, duration_ms=5.0, error="", source="repeater",
    )


def test_mutating_method_requires_explicit_confirmation(project, lab_server):
    tx = _record_login_transaction(project, lab_server)
    result = project.run_rate_limit_probe(tx.id, attempts=10)
    assert result.attempts == []
    assert "confirm" in result.note.lower() or "idempotente" in result.note.lower()
    assert project.list_findings() == []


def test_missing_rate_limit_persists_a_finding(project, lab_server):
    tx = _record_login_transaction(project, lab_server)
    result = project.run_rate_limit_probe(tx.id, attempts=10, confirm_mutating=True)

    assert result.throttle_detected is False
    findings = project.list_findings()
    assert any(f.rule_id == "missing-rate-limiting" and f.engine == "rate_limit" for f in findings)
    finding = next(f for f in findings if f.rule_id == "missing-rate-limiting")
    assert finding.severity.value == "medium"
    assert finding.confidence.value == "potential"


def test_running_other_engine_scan_does_not_erase_the_rate_limit_finding(project, lab_server):
    tx = _record_login_transaction(project, lab_server)
    project.run_rate_limit_probe(tx.id, attempts=10, confirm_mutating=True)
    assert any(f.rule_id == "missing-rate-limiting" for f in project.list_findings())

    project.scan_transaction_passively(tx.id)

    findings = project.list_findings()
    assert any(f.rule_id == "missing-rate-limiting" for f in findings)


def test_transaction_that_does_not_exist_returns_none(project):
    assert project.run_rate_limit_probe(99999, attempts=5) is None


def _record_login_transaction_on(project, lab_server):
    port = lab_server.server_address[1]
    return project.record_transaction(
        method="POST", url=f"http://127.0.0.1:{port}/login",
        request_headers={}, request_body="user=admin&pass=x",
        status_code=401, response_headers={}, response_body="invalid credentials",
        response_size=19, duration_ms=5.0, error="", source="repeater",
    )


def test_soft_block_persists_a_different_finding_than_missing_rate_limiting(
    tmp_path: Path, soft_block_lab_server,
):
    pm = ProjectManager(projects_dir=tmp_path)
    project = pm.create_project("RateLimitSoftBlock", allow_private_targets=True)
    project.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    tx = _record_login_transaction_on(project, soft_block_lab_server)

    result = project.run_rate_limit_probe(tx.id, attempts=9, confirm_mutating=True)

    assert result.throttle_detected is False
    assert result.soft_block_suspected is True
    findings = project.list_findings()
    assert any(f.rule_id == "rate-limit-soft-block-suspected" and f.engine == "rate_limit" for f in findings)
    assert not any(f.rule_id == "missing-rate-limiting" for f in findings)
    finding = next(f for f in findings if f.rule_id == "rate-limit-soft-block-suspected")
    assert finding.severity.value == "low"
    assert finding.confidence.value == "potential"
    project.close()
