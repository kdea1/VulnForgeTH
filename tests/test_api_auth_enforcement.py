"""Pruebas de core.api.auth_enforcement: cruzar lo que una
especificacion OpenAPI declara sobre autenticacion contra el trafico
observado."""
from __future__ import annotations

from vulnforge.core.api.auth_enforcement import ObservedRequest, check_declared_auth_not_enforced
from vulnforge.core.api.openapi_importer import parse_openapi

_SPEC = """
{
  "openapi": "3.0.0",
  "info": {"title": "Demo", "version": "1.0"},
  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
  "paths": {
    "/admin/users/{id}": {
      "get": {"security": [{"bearerAuth": []}], "responses": {"200": {}}}
    },
    "/public/ping": {
      "get": {"responses": {"200": {}}}
    }
  }
}
"""


def _spec():
    return parse_openapi(_SPEC, format_hint="json")


def test_protected_endpoint_answering_2xx_without_credentials_is_flagged():
    observed = [
        ObservedRequest("GET", "https://api.test/admin/users/42", 200, {}, transaction_id=1),
    ]
    findings = check_declared_auth_not_enforced(_spec(), observed)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "api-declared-auth-not-enforced"
    assert finding.confidence == "high_confidence"
    assert finding.severity == "high"
    assert finding.transaction_id == 1


def test_protected_endpoint_with_authorization_header_is_not_flagged():
    observed = [
        ObservedRequest(
            "GET", "https://api.test/admin/users/42", 200,
            {"Authorization": "Bearer xyz"}, transaction_id=1,
        ),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []


def test_protected_endpoint_with_cookie_header_is_not_flagged():
    observed = [
        ObservedRequest(
            "GET", "https://api.test/admin/users/42", 200,
            {"Cookie": "session=abc"}, transaction_id=1,
        ),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []


def test_protected_endpoint_with_api_key_header_is_not_flagged():
    observed = [
        ObservedRequest(
            "GET", "https://api.test/admin/users/42", 200,
            {"X-API-Key": "abc123"}, transaction_id=1,
        ),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []


def test_protected_endpoint_answering_non_2xx_is_not_flagged():
    observed = [
        ObservedRequest("GET", "https://api.test/admin/users/42", 401, {}, transaction_id=1),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []


def test_endpoint_without_declared_security_is_never_flagged():
    observed = [
        ObservedRequest("GET", "https://api.test/public/ping", 200, {}, transaction_id=1),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []


def test_non_matching_method_is_not_flagged():
    observed = [
        ObservedRequest("POST", "https://api.test/admin/users/42", 200, {}, transaction_id=1),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []


def test_non_matching_path_is_not_flagged():
    observed = [
        ObservedRequest("GET", "https://api.test/admin/orders/42", 200, {}, transaction_id=1),
    ]
    assert check_declared_auth_not_enforced(_spec(), observed) == []
