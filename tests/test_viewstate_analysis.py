"""Pruebas de la deteccion pasiva de ASP.NET ViewState sin proteccion
MAC (core.scanner.viewstate_analysis)."""
from __future__ import annotations

from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.viewstate_analysis import check_viewstate_mac_protection


def _exchange(body: str, content_type: str = "text/html") -> PassiveExchange:
    return PassiveExchange(
        transaction_id=1, method="GET", url="http://objetivo.test/default.aspx",
        request_headers={}, response_headers={"Content-Type": content_type},
        response_body=body, status_code=200,
    )


def test_viewstate_without_mac_is_flagged_critical_confirmed():
    html = """
    <html><body><form method="POST" action="/default.aspx">
        <input type="hidden" name="__VIEWSTATE" value="/wEPDwUKLTE2MTQ=">
        <input type="hidden" name="__EVENTVALIDATION" value="abc">
    </form></body></html>
    """
    findings = check_viewstate_mac_protection(_exchange(html))
    assert len(findings) == 1
    assert findings[0].rule_id == "aspnet-viewstate-without-mac"
    assert findings[0].severity == "critical"
    assert findings[0].confidence == "confirmed"


def test_viewstate_with_mac_is_not_flagged():
    html = """
    <html><body><form method="POST" action="/default.aspx">
        <input type="hidden" name="__VIEWSTATE" value="/wEPDwUKLTE2MTQ=">
        <input type="hidden" name="__VIEWSTATEMAC" value="xyz123">
    </form></body></html>
    """
    findings = check_viewstate_mac_protection(_exchange(html))
    assert findings == []


def test_page_without_any_viewstate_is_not_flagged():
    html = '<html><body><form method="POST"><input name="q"></form></body></html>'
    findings = check_viewstate_mac_protection(_exchange(html))
    assert findings == []


def test_non_html_response_is_ignored():
    findings = check_viewstate_mac_protection(_exchange('{"a": 1}', content_type="application/json"))
    assert findings == []


def test_field_name_matching_is_case_insensitive():
    html = """
    <form method="POST">
        <input type="hidden" name="__viewstate" value="abc">
        <input type="hidden" name="__viewstatemac" value="xyz">
    </form>
    """
    findings = check_viewstate_mac_protection(_exchange(html))
    assert findings == []


def test_multiple_forms_evaluated_independently():
    html = """
    <form action="/a" method="POST"><input name="__VIEWSTATE" value="x"></form>
    <form action="/b" method="POST">
        <input name="__VIEWSTATE" value="y">
        <input name="__VIEWSTATEMAC" value="z">
    </form>
    """
    findings = check_viewstate_mac_protection(_exchange(html))
    assert len(findings) == 1
    assert "/a" in findings[0].evidence
