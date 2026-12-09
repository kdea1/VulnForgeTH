"""Prueba de integracion de la regla de Prototype Pollution: un servidor
de laboratorio que simula un merge recursivo ingenuo (vulnerable, que
refleja cualquier clave incluyendo '__proto__') y su contraparte que
bloquea explicitamente esa clave (segura)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


def _naive_merge(target: dict, source: dict) -> dict:
    """Simula lodash.merge SIN proteccion: fusiona recursivamente
    cualquier clave, incluido '__proto__', en un dict de Python comun
    (aca no hay prototipos reales de JS, pero la respuesta SI refleja
    lo que se fusiono, que es lo que la regla observa de verdad)."""
    result = dict(target)
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _naive_merge(result[key], value)
        else:
            result[key] = value
    return result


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

        if self.path == "/config":
            merged = _naive_merge({"theme": "dark"}, data)
            body = json.dumps(merged).encode()
        elif self.path == "/config-safe":
            safe_data = {k: v for k, v in data.items() if k not in ("__proto__", "constructor", "prototype")}
            merged = {**{"theme": "dark"}, **safe_data}
            body = json.dumps(merged).encode()
        else:
            self.send_response(404)
            self.end_headers()
            return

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


def test_detects_prototype_pollution_on_vulnerable_endpoint(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"lang": "es"})
    findings = _engine(ActiveScanConfig(include_mutating_methods=True)).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/config",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body='{"theme": "dark", "lang": "es"}',
    )
    pp_findings = [f for f in findings if f.rule_id == "prototype-pollution-reflected"]
    assert len(pp_findings) == 1
    assert pp_findings[0].severity == "high"
    assert pp_findings[0].confidence == "potential"


def test_no_false_positive_against_protected_endpoint(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"lang": "es"})
    findings = _engine(ActiveScanConfig(include_mutating_methods=True)).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/config-safe",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body='{"theme": "dark", "lang": "es"}',
    )
    assert not any(f.rule_id == "prototype-pollution-reflected" for f in findings)


def test_prototype_pollution_rule_can_be_disabled(lab_server):
    port = lab_server.server_address[1]
    baseline_body = json.dumps({"lang": "es"})
    config = ActiveScanConfig(include_mutating_methods=True, enable_prototype_pollution=False)
    findings = _engine(config).scan_exchange(
        transaction_id=1, method="POST", url=f"http://127.0.0.1:{port}/config",
        request_headers={"Content-Type": "application/json"}, request_body=baseline_body,
        baseline_status=200, baseline_response_body='{"theme": "dark", "lang": "es"}',
    )
    assert not any(f.rule_id == "prototype-pollution-reflected" for f in findings)
