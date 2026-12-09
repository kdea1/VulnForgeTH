"""Prueba de integracion: `scan_history_actively` corta el lote si
detecta que la sesion expiro a mitad de camino (reverificacion
periodica contra una URL de prueba), en vez de seguir probando a
ciegas contra una app deslogueada."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.active.engine import ActiveScanConfig


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/session-check":
            with self.server.lock:
                self.server.session_check_calls += 1
                expired = self.server.session_check_calls > self.server.calls_before_expiry
            self._respond(401 if expired else 200, b"ok" if not expired else b"login required")
            return
        self._respond(200, b"<html><body>contenido normal</body></html>")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    server.lock = threading.Lock()
    server.session_check_calls = 0
    server.calls_before_expiry = 1  # la 1ra verificacion da 200, la 2da ya da 401
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("SessionExpiry", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_transactions(project, lab_server, count: int):
    port = lab_server.server_address[1]
    for i in range(count):
        project.record_transaction(
            method="GET", url=f"http://127.0.0.1:{port}/page{i}", request_headers={}, request_body="",
            status_code=200, response_headers={"Content-Type": "text/html"},
            response_body="<html><body>contenido normal</body></html>", response_size=30,
            duration_ms=5.0, error="", source="repeater",
        )


def test_scan_stops_early_when_session_expires_mid_batch(project, lab_server):
    _record_transactions(project, lab_server, count=6)
    port = lab_server.server_address[1]
    config = ActiveScanConfig(max_requests_per_transaction=1)  # escaneo barato, no importa que encuentre

    total, errors = project.scan_history_actively(
        config, session_check_url=f"http://127.0.0.1:{port}/session-check", session_check_every=2,
    )

    # Reverifica cada 2 transacciones: tras la 2da (200, ok) sigue; tras
    # la 4ta (401, expirada) corta - nunca llega a procesar la 5ta/6ta.
    assert any("expirado" in err.lower() for err in errors)
    assert lab_server.session_check_calls == 2


def test_scan_runs_to_completion_when_session_check_is_not_configured(project, lab_server):
    _record_transactions(project, lab_server, count=6)
    config = ActiveScanConfig(max_requests_per_transaction=1)

    total, errors = project.scan_history_actively(config)

    assert not any("expirado" in err.lower() for err in errors)
    assert lab_server.session_check_calls == 0


def test_scan_completes_normally_when_session_never_expires(project, lab_server):
    lab_server.calls_before_expiry = 1000  # nunca expira dentro de esta corrida
    _record_transactions(project, lab_server, count=6)
    port = lab_server.server_address[1]
    config = ActiveScanConfig(max_requests_per_transaction=1)

    total, errors = project.scan_history_actively(
        config, session_check_url=f"http://127.0.0.1:{port}/session-check", session_check_every=2,
    )

    assert not any("expirado" in err.lower() for err in errors)
    assert lab_server.session_check_calls == 3  # tras la 2da, 4ta y 6ta transaccion
