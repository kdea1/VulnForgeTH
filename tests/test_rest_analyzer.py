"""Pruebas del analizador REST: exposicion de claves JSON sensibles."""
from __future__ import annotations

import json

from vulnforge.core.api.rest_analyzer import check_sensitive_json_exposure


def test_detects_password_field_in_json_response():
    body = json.dumps({"id": 1, "username": "admin", "password": "s3cr3t"})
    findings = check_sensitive_json_exposure(
        "GET", "https://x.test/api/user", {"Content-Type": "application/json"}, body, transaction_id=1
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "api-sensitive-json-key-exposed"
    assert "password" in findings[0].evidence


def test_detects_nested_sensitive_key():
    body = json.dumps({"user": {"profile": {"api_key": "AKIA123"}}})
    findings = check_sensitive_json_exposure(
        "GET", "https://x.test/api/user", {"Content-Type": "application/json"}, body, transaction_id=1
    )
    assert len(findings) == 1
    assert "api_key" in findings[0].evidence


def test_ignores_sensitive_key_with_null_or_empty_value():
    body = json.dumps({"password": None, "token": ""})
    findings = check_sensitive_json_exposure(
        "GET", "https://x.test/api/user", {"Content-Type": "application/json"}, body, transaction_id=1
    )
    assert findings == []


def test_ignores_non_json_content_type():
    body = '{"password": "s3cr3t"}'
    findings = check_sensitive_json_exposure(
        "GET", "https://x.test/", {"Content-Type": "text/html"}, body, transaction_id=1
    )
    assert findings == []


def test_ignores_invalid_json_body():
    findings = check_sensitive_json_exposure(
        "GET", "https://x.test/", {"Content-Type": "application/json"}, "no es json", transaction_id=1
    )
    assert findings == []


def test_clean_response_yields_no_findings():
    body = json.dumps({"id": 1, "username": "admin"})
    findings = check_sensitive_json_exposure(
        "GET", "https://x.test/", {"Content-Type": "application/json"}, body, transaction_id=1
    )
    assert findings == []
