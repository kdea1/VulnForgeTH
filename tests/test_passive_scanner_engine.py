"""Pruebas del motor que combina todas las reglas pasivas."""
from __future__ import annotations

from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.passive.engine import run_passive_rules


def test_run_passive_rules_combines_multiple_findings():
    exchange = PassiveExchange(
        transaction_id=1, method="GET", url="https://x.test/",
        request_headers={},
        response_headers={
            "Content-Type": "text/html",
            "Server": "nginx/1.18.0",
            "Set-Cookie": "session=abc",
        },
        response_body="",
        status_code=200,
    )
    findings = run_passive_rules(exchange)
    rule_ids = {f.rule_id for f in findings}

    assert "missing-csp" in rule_ids
    assert "server-banner-version" in rule_ids
    assert "cookie-missing-secure" in rule_ids
    assert "cookie-missing-httponly" in rule_ids


def test_clean_https_response_yields_few_or_no_findings():
    exchange = PassiveExchange(
        transaction_id=1, method="GET", url="https://x.test/api/data",
        request_headers={},
        response_headers={
            "Content-Type": "application/json",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
        },
        response_body='{"ok": true}',
        status_code=200,
    )
    findings = run_passive_rules(exchange)
    # Una API JSON sin cookies ni CORS, con los headers basicos presentes,
    # no deberia generar ningun hallazgo (CSP/X-Frame-Options son solo
    # para HTML).
    assert findings == []
