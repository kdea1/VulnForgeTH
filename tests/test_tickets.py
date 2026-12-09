"""Pruebas de creacion de tickets (GitHub/Jira) usando httpx.MockTransport:
verifican la URL, los headers de autenticacion y el cuerpo exactos que se
mandarian a la API real, sin tocar la red ni necesitar una cuenta real.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

import httpx
import pytest

from vulnforge.core.integrations.tickets import (
    build_jira_description,
    build_markdown_body,
    create_github_issue,
    create_jira_issue,
)


@dataclass
class _F:
    id: int = 1
    title: str = "Posible XSS reflejado en q"
    severity: str = "high"
    confidence: str = "confirmed"
    engine: str = "active"
    rule_id: str = "reflected-xss"
    method: str = "GET"
    url: str = "https://app.objetivo.test/buscar?q=1"
    evidence: str = "payload reflejado: <script>alert(1)</script>"
    description: str = "El valor inyectado aparece sin escapar."
    recommendation: str = "Escapar la entrada del usuario."


def test_markdown_body_includes_the_key_fields():
    body = build_markdown_body(_F())
    assert "ALTA" in body
    assert "reflected-xss" in body
    assert "app.objetivo.test" in body
    assert "<script>alert(1)</script>" in body  # la evidencia va textual, no se escapa de mas
    assert "hallazgo #1" in body


def test_github_issue_request_shape_and_success_parsing():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers["authorization"]
        captured["body"] = json.loads(request.content)
        return httpx.Response(201, json={"html_url": "https://github.com/o/r/issues/7", "number": 7})

    result = create_github_issue("o/r", "ghp_token123", _F(), transport=httpx.MockTransport(handler))

    assert captured["url"] == "https://api.github.com/repos/o/r/issues"
    assert captured["auth"] == "Bearer ghp_token123"
    assert captured["body"]["title"] == "[ALTA] Posible XSS reflejado en q"
    assert "severity:high" in captured["body"]["labels"]
    assert result.ok
    assert result.key == "7"
    assert result.url == "https://github.com/o/r/issues/7"


def test_github_issue_error_response_is_reported_not_raised():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    result = create_github_issue("o/r", "token-malo", _F(), transport=httpx.MockTransport(handler))
    assert not result.ok
    assert "401" in result.error
    assert "Bad credentials" in result.error


def test_github_network_error_is_reported_not_raised():
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no se pudo conectar")

    result = create_github_issue("o/r", "t", _F(), transport=httpx.MockTransport(handler))
    assert not result.ok
    assert "GitHub" in result.error


def test_jira_description_is_valid_atlassian_document_format():
    adf = build_jira_description(_F())
    assert adf["type"] == "doc"
    assert adf["version"] == 1
    assert all(block["type"] == "paragraph" for block in adf["content"])
    flattened = " ".join(
        node.get("text", "") for block in adf["content"] for node in block["content"]
    )
    assert "reflected-xss" in flattened
    assert "hallazgo #1" in flattened


def test_jira_issue_request_shape_uses_basic_auth_and_builds_the_browse_url():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth_header"] = request.headers["authorization"]
        captured["body"] = json.loads(request.content)
        return httpx.Response(201, json={"key": "SEC-42"})

    result = create_jira_issue(
        "https://acme.atlassian.net", "dev@acme.com", "jira-token", "SEC", _F(),
        transport=httpx.MockTransport(handler),
    )

    assert captured["url"] == "https://acme.atlassian.net/rest/api/3/issue"
    assert captured["auth_header"].startswith("Basic ")
    assert captured["body"]["fields"]["project"]["key"] == "SEC"
    assert captured["body"]["fields"]["summary"] == "[ALTA] Posible XSS reflejado en q"
    assert result.ok
    assert result.key == "SEC-42"
    assert result.url == "https://acme.atlassian.net/browse/SEC-42"


def test_jira_trailing_slash_in_base_url_does_not_break_the_endpoint():
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://acme.atlassian.net/rest/api/3/issue"
        return httpx.Response(201, json={"key": "SEC-1"})

    result = create_jira_issue(
        "https://acme.atlassian.net/", "a@b.com", "t", "SEC", _F(), transport=httpx.MockTransport(handler)
    )
    assert result.ok


def test_jira_error_response_is_reported_not_raised():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"errorMessages": ["project key is required"]})

    result = create_jira_issue(
        "https://acme.atlassian.net", "a@b.com", "t", "", _F(), transport=httpx.MockTransport(handler)
    )
    assert not result.ok
    assert "project key is required" in result.error
