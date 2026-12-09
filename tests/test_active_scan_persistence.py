"""Pruebas de integracion: escaneo activo persistido sobre un proyecto
real, y que no borre los hallazgos del escaner pasivo (ni viceversa).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.active.engine import ActiveScanConfig

BASELINE_BODY = "<html>5 resultados encontrados</html>"


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        q = qs.get("q", [""])[0]
        if "'" in q:
            body = ("Error: You have an error in your SQL syntax near '" + q + "'").encode()
            self.send_response(500)
        else:
            body = BASELINE_BODY.encode()
            self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("EscaneoActivo", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_vulnerable_transaction(project, lab_server):
    port = lab_server.server_address[1]
    return project.record_transaction(
        method="GET", url=f"http://127.0.0.1:{port}/search?q=1",
        request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html", "Set-Cookie": "session=abc"},
        response_body=BASELINE_BODY, response_size=len(BASELINE_BODY), duration_ms=5.0, error="",
        source="repeater",
    )


def test_scan_transaction_actively_persists_findings(project, lab_server):
    tx = _record_vulnerable_transaction(project, lab_server)
    findings = project.scan_transaction_actively(tx.id)
    assert any(f.rule_id == "sqli-error-based" for f in findings)

    stored = project.list_findings()
    assert any(f.engine == "active" for f in stored)


def test_active_scan_does_not_remove_passive_findings(project, lab_server):
    tx = _record_vulnerable_transaction(project, lab_server)
    passive_findings = project.scan_transaction_passively(tx.id)
    assert len(passive_findings) > 0  # cookie sin Secure/HttpOnly, falta CSP, etc.

    project.scan_transaction_actively(tx.id)

    stored = project.list_findings()
    engines_present = {f.engine for f in stored}
    assert "passive" in engines_present
    assert "active" in engines_present


def test_rescanning_actively_replaces_only_active_findings(project, lab_server):
    tx = _record_vulnerable_transaction(project, lab_server)
    project.scan_transaction_passively(tx.id)
    project.scan_transaction_actively(tx.id)
    first_total = len(project.list_findings())

    project.scan_transaction_actively(tx.id)
    second_total = len(project.list_findings())

    assert first_total == second_total  # el re-escaneo activo no duplica ni toca lo pasivo


def test_scan_history_actively_covers_all_transactions(project, lab_server):
    _record_vulnerable_transaction(project, lab_server)
    port = lab_server.server_address[1]
    project.record_transaction(
        method="GET", url=f"http://127.0.0.1:{port}/search?q=normal",
        request_headers={}, request_body="", status_code=200,
        response_headers={"Content-Type": "text/html"}, response_body=BASELINE_BODY,
        response_size=len(BASELINE_BODY), duration_ms=5.0, error="", source="proxy",
    )
    total, errors = project.scan_history_actively(ActiveScanConfig(max_requests_per_transaction=10))
    assert total >= 1
    assert errors == []
