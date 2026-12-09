"""Prueba de integracion del analizador GraphQL contra un servidor de
laboratorio que simula un endpoint GraphQL real con introspeccion
habilitada, y contra un endpoint comun que NO es GraphQL (control
negativo).
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.api.graphql_analyzer import build_graphql_findings, probe_graphql_endpoint
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {}

        if isinstance(payload, list):
            if self.path == "/graphql":
                # Batching aceptado: responde un array con una respuesta por item.
                responses = [{"data": {"__typename": "Query"}} for _ in payload]
                self._respond(200, json.dumps(responses).encode())
                return
            if self.path == "/graphql-no-batching":
                self._respond(400, b'{"errors": [{"message": "Batching not supported"}]}')
                return
            self._respond(404, b"not found")
            return

        query = payload.get("query", "") if isinstance(payload, dict) else ""

        if "__schema" in query and "fields {" in query:
            # Query profunda de introspeccion (el probe de profundidad).
            if self.path == "/graphql-depth-limited":
                self._respond(
                    200,
                    json.dumps({"errors": [{"message": "Query exceeds maximum operation depth of 10"}]}).encode(),
                )
                return
            # Cualquier otro path "resuelve" la query profunda sin quejarse.
            self._respond(200, json.dumps({"data": {"__schema": {"queryType": {"fields": []}}}}).encode())
            return

        if self.path in ("/graphql", "/graphql-no-batching", "/graphql-depth-limited"):
            if "__schema" in query:
                body = json.dumps(
                    {
                        "data": {
                            "__schema": {
                                "queryType": {"name": "Query"},
                                "mutationType": {"name": "Mutation"},
                                "subscriptionType": None,
                                "types": [{"kind": "OBJECT", "name": "Query"}, {"kind": "OBJECT", "name": "User"}],
                            }
                        }
                    }
                ).encode()
            elif "__typename" in query:
                body = json.dumps({"data": {"__typename": "Query"}}).encode()
            else:
                body = json.dumps({"errors": [{"message": "Cannot query field"}]}).encode()
            self._respond(200, body)
            return

        if self.path == "/not-graphql":
            self._respond(200, b'{"status": "ok"}')
            return

        self._respond(404, b"not found")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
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


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules, allow_private_targets=True)


def test_detects_graphql_endpoint_and_introspection(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql", _scope_manager())
    assert result.is_graphql is True
    assert result.introspection_enabled is True
    assert result.type_count == 2
    assert result.query_type_name == "Query"
    assert result.mutation_type_name == "Mutation"


def test_non_graphql_endpoint_is_not_flagged(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/not-graphql", _scope_manager())
    assert result.is_graphql is False
    assert result.introspection_enabled is False


def test_out_of_scope_endpoint_is_never_contacted(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql", _scope_manager(allow=False))
    assert result.is_graphql is False
    assert "alcance" in result.error.lower()


def test_build_findings_only_when_introspection_enabled(lab_server):
    port = lab_server.server_address[1]
    graphql_result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql", _scope_manager())
    findings = build_graphql_findings(graphql_result)
    rule_ids = {f.rule_id for f in findings}
    assert "graphql-introspection-enabled" in rule_ids
    introspection_finding = next(f for f in findings if f.rule_id == "graphql-introspection-enabled")
    assert introspection_finding.confidence == "informative"  # nunca "confirmado" solo por tener introspeccion

    non_graphql_result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/not-graphql", _scope_manager())
    assert build_graphql_findings(non_graphql_result) == []


def test_detects_batching_enabled(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql", _scope_manager())
    assert result.is_graphql is True
    assert result.batching_enabled is True

    findings = build_graphql_findings(result)
    batching_findings = [f for f in findings if f.rule_id == "graphql-batching-enabled"]
    assert len(batching_findings) == 1
    assert batching_findings[0].severity == "medium"
    assert batching_findings[0].confidence == "potential"


def test_no_false_positive_when_batching_is_rejected(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql-no-batching", _scope_manager())
    assert result.is_graphql is True
    assert result.batching_enabled is False
    assert not any(f.rule_id == "graphql-batching-enabled" for f in build_graphql_findings(result))


def test_detects_unbounded_query_depth(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql", _scope_manager())
    assert result.is_graphql is True
    assert result.unbounded_query_depth is True

    findings = build_graphql_findings(result)
    depth_findings = [f for f in findings if f.rule_id == "graphql-unbounded-query-depth"]
    assert len(depth_findings) == 1
    assert depth_findings[0].severity == "medium"
    assert depth_findings[0].confidence == "potential"


def test_no_false_positive_when_depth_is_limited(lab_server):
    port = lab_server.server_address[1]
    result = probe_graphql_endpoint(f"http://127.0.0.1:{port}/graphql-depth-limited", _scope_manager())
    assert result.is_graphql is True
    assert result.unbounded_query_depth is False
    assert not any(f.rule_id == "graphql-unbounded-query-depth" for f in build_graphql_findings(result))
