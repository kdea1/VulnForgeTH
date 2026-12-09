"""Pruebas del cliente HTTP: aplicacion del alcance y manejo de respuestas.

Se usa httpx.MockTransport para no depender de red real.
"""
from __future__ import annotations

import httpx
import pytest

from vulnforge.core.http_client import VulnForgeHttpClient, redact_headers
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager, ScopeViolation


def _allow_manager(pattern: str) -> ScopeManager:
    rule = ScopeRule(host_pattern=pattern, rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def _mock_transport(status_code: int = 200, body: bytes = b'{"ok": true}') -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, content=body, headers={"content-type": "application/json"})

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_successful_request_is_recorded():
    manager = _allow_manager("127.0.0.1")
    client = VulnForgeHttpClient(manager, transport=_mock_transport())

    result = await client.send("GET", "http://127.0.0.1/api/ping")

    assert result.status_code == 200
    assert result.response_body == '{"ok": true}'
    assert result.error == ""
    assert result.duration_ms >= 0


@pytest.mark.asyncio
async def test_out_of_scope_request_raises():
    manager = ScopeManager(rules=[])
    client = VulnForgeHttpClient(manager, transport=_mock_transport())

    with pytest.raises(ScopeViolation):
        await client.send("GET", "https://no-autorizado.test/")


@pytest.mark.asyncio
async def test_max_response_bytes_truncates_body():
    manager = _allow_manager("127.0.0.1")
    big_body = b"A" * 100
    client = VulnForgeHttpClient(
        manager, transport=_mock_transport(body=big_body), max_response_bytes=10
    )

    result = await client.send("GET", "http://127.0.0.1/big")
    assert len(result.response_body) == 10


def test_redact_headers_hides_sensitive_values():
    headers = {"Authorization": "Bearer secreto", "Content-Type": "application/json"}
    redacted = redact_headers(headers)
    assert redacted["Authorization"] == "***REDACTED***"
    assert redacted["Content-Type"] == "application/json"
