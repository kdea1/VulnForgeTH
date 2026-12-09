"""Pruebas de integracion: la prueba de logica de negocio corrida
desde un proyecto real persiste un hallazgo cuando corresponde, exige
confirmacion explicita para metodos no idempotentes, y no pisa los
hallazgos de otros motores sobre la misma transaccion."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager


class _TrustsClientHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = b"{\"ok\": true}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TrustsClientHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("LogicaDeNegocio", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


_BODY = json.dumps({"items": [{"name": "widget", "price": 50, "qty": 2}], "total": 100})


def _record_checkout_transaction(project, lab_server):
    port = lab_server.server_address[1]
    return project.record_transaction(
        method="POST", url=f"http://127.0.0.1:{port}/cart/checkout",
        request_headers={"Content-Type": "application/json"}, request_body=_BODY,
        status_code=200, response_headers={}, response_body="{\"ok\": true}",
        response_size=12, duration_ms=5.0, error="", source="repeater",
    )


def test_mutating_method_requires_explicit_confirmation(project, lab_server):
    tx = _record_checkout_transaction(project, lab_server)
    result = project.run_business_logic_probe(tx.id)
    assert result.ran is False
    assert "confirm" in result.note.lower() or "idempotente" in result.note.lower()
    assert project.list_findings() == []


def test_accepted_tampering_persists_a_finding(project, lab_server):
    tx = _record_checkout_transaction(project, lab_server)
    result = project.run_business_logic_probe(tx.id, confirm_mutating=True)

    assert len(result.suspected_issues) > 0
    findings = project.list_findings()
    assert any(
        f.rule_id == "business-logic-parameter-tampering" and f.engine == "business_logic" for f in findings
    )
    finding = next(f for f in findings if f.rule_id == "business-logic-parameter-tampering")
    assert finding.severity.value == "medium"
    assert finding.confidence.value == "potential"


def test_running_other_engine_scan_does_not_erase_the_business_logic_finding(project, lab_server):
    tx = _record_checkout_transaction(project, lab_server)
    project.run_business_logic_probe(tx.id, confirm_mutating=True)
    assert any(f.rule_id == "business-logic-parameter-tampering" for f in project.list_findings())

    project.scan_transaction_passively(tx.id)

    findings = project.list_findings()
    assert any(f.rule_id == "business-logic-parameter-tampering" for f in findings)


def test_transaction_that_does_not_exist_returns_none(project):
    assert project.run_business_logic_probe(99999) is None


def test_rerun_that_finds_nothing_clears_the_stale_finding(project, lab_server):
    # Bug real: si una corrida anterior encontro un problema (campo de
    # precio/cantidad manipulable) y la MISMA transaccion ya no tiene
    # ese campo en una corrida posterior (ej. el body cambio), el
    # hallazgo viejo debe desaparecer, no quedar para siempre.
    from vulnforge.core.models import HttpTransaction

    tx = _record_checkout_transaction(project, lab_server)
    project.run_business_logic_probe(tx.id, confirm_mutating=True)
    assert any(f.rule_id == "business-logic-parameter-tampering" for f in project.list_findings())

    with project.db.session() as session:
        row = session.get(HttpTransaction, tx.id)
        row.request_body = json.dumps({"note": "sin campos de precio ni cantidad"})
        session.commit()

    project.run_business_logic_probe(tx.id, confirm_mutating=True)
    assert project.list_findings() == []
