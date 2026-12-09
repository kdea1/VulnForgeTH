"""Pruebas de la deteccion pasiva de CSRF (core.scanner.csrf_analysis)."""
from __future__ import annotations

from vulnforge.core.scanner.csrf_analysis import check_csrf_protection
from vulnforge.core.scanner.finding import PassiveExchange


def _exchange(body: str, content_type: str = "text/html") -> PassiveExchange:
    return PassiveExchange(
        transaction_id=1, method="GET", url="http://objetivo.test/perfil",
        request_headers={}, response_headers={"Content-Type": content_type},
        response_body=body, status_code=200,
    )


def test_post_form_without_token_field_is_flagged():
    html = """
    <html><body>
    <form action="/cambiar-email" method="POST">
        <input name="email" type="text">
        <input name="submit" type="submit">
    </form>
    </body></html>
    """
    findings = check_csrf_protection(_exchange(html))
    assert len(findings) == 1
    assert findings[0].rule_id == "csrf-missing-token"
    assert findings[0].severity == "medium"
    assert findings[0].confidence == "potential"


def test_post_form_with_csrf_token_field_is_not_flagged():
    html = """
    <html><body>
    <form action="/cambiar-email" method="POST">
        <input name="csrf_token" type="hidden" value="abc123">
        <input name="email" type="text">
    </form>
    </body></html>
    """
    findings = check_csrf_protection(_exchange(html))
    assert findings == []


def test_get_form_is_never_flagged():
    html = '<form action="/buscar" method="GET"><input name="q"></form>'
    findings = check_csrf_protection(_exchange(html))
    assert findings == []


def test_non_html_response_is_ignored():
    findings = check_csrf_protection(_exchange('{"form": "post"}', content_type="application/json"))
    assert findings == []


def test_multiple_forms_each_evaluated_independently():
    html = """
    <form action="/a" method="POST"><input name="x"></form>
    <form action="/b" method="POST"><input name="authenticity_token" type="hidden"></form>
    """
    findings = check_csrf_protection(_exchange(html))
    assert len(findings) == 1
    assert "/a" in findings[0].evidence


def test_nonce_field_also_counts_as_token():
    html = '<form action="/x" method="POST"><input name="nonce" type="hidden"></form>'
    findings = check_csrf_protection(_exchange(html))
    assert findings == []
