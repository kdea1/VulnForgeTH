"""Pruebas de reverificacion de hallazgos (core.retest + OpenProject)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnforge.core.models import FindingStatus, ScopeRuleType
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.retest import GONE, NOT_RETESTABLE, PRESENT

# El servidor agrega o no el header HSTS segun esta bandera: asi se simula
# que el problema (falta X-Content-Type-Options -> hallazgo pasivo) se "corrige" entre una
# reverificacion y otra.
_STATE = {"fixed": False}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if _STATE["fixed"]:
            self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    _STATE["fixed"] = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    manager = ProjectManager(projects_dir=tmp_path)
    proj = manager.create_project("Retest", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    port = lab_server.server_address[1]
    tx = proj.record_transaction(
        method="GET", url=f"http://127.0.0.1:{port}/", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"}, response_body="ok",
        response_size=2, duration_ms=1.0, error="", source="proxy",
    )
    proj.scan_transaction_passively(tx.id)  # genera el hallazgo missing-x-content-type-options real
    yield proj, port
    proj.close()


def _xcto_finding(proj):
    return next(f for f in proj.list_findings() if f.rule_id == "missing-x-content-type-options")


def test_retest_reports_present_when_still_vulnerable(project):
    proj, _port = project
    finding = _xcto_finding(proj)
    result = proj.retest_finding(finding.id)
    assert result.outcome == PRESENT
    refreshed = _xcto_finding(proj)
    assert refreshed.status == FindingStatus.CONFIRMED_BY_ANALYST
    assert "Reverificado" in refreshed.analyst_notes


def test_retest_marks_resolved_when_the_fix_landed(project):
    proj, _port = project
    _STATE["fixed"] = True  # el servidor ahora manda X-Content-Type-Options
    finding = _xcto_finding(proj)
    result = proj.retest_finding(finding.id)
    assert result.outcome == GONE
    refreshed = _xcto_finding(proj)
    assert refreshed.status == FindingStatus.RESOLVED
    assert "ya NO aparece" in refreshed.analyst_notes


def test_standalone_finding_without_transaction_is_not_retestable(project):
    from vulnforge.core.scanner.finding import Finding

    proj, _port = project
    proj.record_standalone_finding(Finding(
        rule_id="tls-weak-protocol-version", title="TLS debil", category="transport-security",
        severity="high", confidence="confirmed", url="https://x.test/", method="GET",
        evidence="e", description="", recommendation="", engine="tls",
    ))
    tls = next(f for f in proj.list_findings() if f.engine == "tls")
    result = proj.retest_finding(tls.id)
    assert result.outcome == NOT_RETESTABLE
    # No se toca el estado de algo que no se puede reverificar.
    assert next(f for f in proj.list_findings() if f.engine == "tls").status == FindingStatus.NEW
