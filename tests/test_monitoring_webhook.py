"""Pruebas del webhook de monitoreo continuo (core.monitoring.webhook),
con httpx.MockTransport (mismo patron que core.integrations.tickets):
nunca toca la red real."""
from __future__ import annotations

import httpx

from vulnforge.core.monitoring.webhook import send_webhook_notification


def test_generic_payload_includes_summary_and_titles():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = request.read()
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    ok, err = send_webhook_notification(
        "https://ejemplo.test/webhook", "Mi Proyecto", {"nuevos": 2, "corregidos": 0},
        ["SQLi en /login", "XSS en /buscar"], webhook_format="generic", transport=transport,
    )
    assert ok
    assert err == ""
    import json
    body = json.loads(captured["body"])
    assert body["project"] == "Mi Proyecto"
    assert body["summary"] == {"nuevos": 2, "corregidos": 0}
    assert body["new_finding_titles"] == ["SQLi en /login", "XSS en /buscar"]


def test_slack_format_uses_text_key():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = request.read()
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    send_webhook_notification(
        "https://hooks.slack.com/x", "Proy", {"nuevos": 1}, ["Algo nuevo"],
        webhook_format="slack", transport=transport,
    )
    import json
    body = json.loads(captured["body"])
    assert "text" in body
    assert "Algo nuevo" in body["text"]
    assert "Proy" in body["text"]


def test_discord_format_uses_content_key():
    transport = httpx.MockTransport(lambda req: httpx.Response(200))
    captured_request = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_request["body"] = request.read()
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    send_webhook_notification(
        "https://discord.test/x", "Proy", {"nuevos": 1}, ["Algo nuevo"],
        webhook_format="discord", transport=transport,
    )
    import json
    body = json.loads(captured_request["body"])
    assert "content" in body


def test_long_title_list_is_truncated_with_a_counter():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = request.read()
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    titles = [f"Hallazgo {i}" for i in range(15)]
    send_webhook_notification(
        "https://ejemplo.test/webhook", "Proy", {"nuevos": 15}, titles,
        webhook_format="slack", transport=transport,
    )
    import json
    body = json.loads(captured["body"])
    assert "... y 5 mas." in body["text"]


def test_http_error_status_is_reported_as_failure():
    transport = httpx.MockTransport(lambda req: httpx.Response(500, text="boom"))
    ok, err = send_webhook_notification(
        "https://ejemplo.test/webhook", "Proy", {"nuevos": 1}, ["x"], transport=transport
    )
    assert not ok
    assert "500" in err


def test_network_error_is_reported_without_raising():
    def _raise(request):
        raise httpx.ConnectError("no se pudo conectar", request=request)

    transport = httpx.MockTransport(_raise)
    ok, err = send_webhook_notification(
        "https://ejemplo.test/webhook", "Proy", {"nuevos": 1}, ["x"], transport=transport
    )
    assert not ok
    assert "no se pudo contactar" in err.lower()
