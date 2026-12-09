"""Prueba de integracion de la regla de Mass Assignment: un servidor de
laboratorio que mapea el cuerpo JSON completo de una solicitud a un
modelo sin lista blanca (vulnerable) y su contraparte que solo acepta
campos permitidos (segura)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager

_ALLOWED_FIELDS = {"name", "email"}


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            data = {}

        if self.path == "/profile":
            # Vulnerable: mapea TODO el cuerpo al "modelo" y lo devuelve tal cual.
            response = dict(data)
        elif self.path == "/profile-safe":
            # Segura: solo copia los campos de la lista blanca.
            response = {k: v for k, v in data.items() if k in _ALLOWED_FIELDS}
        else:
            self.send_response(404)
            self.end_headers()
            return

        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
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


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _engine(config: ActiveScanConfig | None = None) -> ActiveScanEngine:
    return ActiveScanEngine(_scope_manager(), config)


def test_detects_mass_assignment_on_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"name": "Juan", "email": "juan@test.com"})
    findings = _engine(ActiveScanConfig(include_mutating_methods=True)).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/profile",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body=baseline_body,
    )
    ma_findings = [f for f in findings if f.rule_id == "mass-assignment-reflected"]
    assert len(ma_findings) == 1
    assert ma_findings[0].severity == "high"
    assert ma_findings[0].confidence == "high_confidence"
    assert "isAdmin" in ma_findings[0].evidence


def test_no_false_positive_against_whitelisted_endpoint(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"name": "Juan", "email": "juan@test.com"})
    findings = _engine(ActiveScanConfig(include_mutating_methods=True)).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/profile-safe",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body=baseline_body,
    )
    assert not any(f.rule_id == "mass-assignment-reflected" for f in findings)


def test_requires_include_mutating_methods(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"name": "Juan"})
    findings = _engine().scan_exchange(  # include_mutating_methods=False por defecto
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/profile",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body=baseline_body,
    )
    assert findings == []  # el motor corta ANTES de llegar a ninguna regla


def test_mass_assignment_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"name": "Juan"})
    config = ActiveScanConfig(include_mutating_methods=True, enable_mass_assignment=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/profile",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body=baseline_body,
    )
    assert not any(f.rule_id == "mass-assignment-reflected" for f in findings)
