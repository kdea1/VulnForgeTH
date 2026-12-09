"""Pruebas de cada regla del escaner pasivo (logica pura, sin red ni DB)."""
from __future__ import annotations

from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.passive.rules import (
    check_cookie_security,
    check_cors_misconfiguration,
    check_information_disclosure,
    check_mixed_content,
    check_missing_security_headers,
)


def _exchange(
    url="https://objetivo.test/",
    method="GET",
    request_headers=None,
    response_headers=None,
    response_body="",
    status_code=200,
):
    return PassiveExchange(
        transaction_id=1, method=method, url=url,
        request_headers=request_headers or {}, response_headers=response_headers or {},
        response_body=response_body, status_code=status_code,
    )


# --- missing_security_headers ----------------------------------------
def test_flags_missing_hsts_on_https():
    ex = _exchange(url="https://x.test/", response_headers={"Content-Type": "text/plain"})
    findings = check_missing_security_headers(ex)
    assert any(f.rule_id == "missing-hsts" for f in findings)


def test_no_hsts_finding_on_plain_http():
    ex = _exchange(url="http://x.test/", response_headers={"Content-Type": "text/plain"})
    findings = check_missing_security_headers(ex)
    assert not any(f.rule_id == "missing-hsts" for f in findings)


def test_csp_and_frame_checks_only_for_html():
    html_ex = _exchange(response_headers={"Content-Type": "text/html"})
    json_ex = _exchange(response_headers={"Content-Type": "application/json"})
    html_findings = {f.rule_id for f in check_missing_security_headers(html_ex)}
    json_findings = {f.rule_id for f in check_missing_security_headers(json_ex)}
    assert "missing-csp" in html_findings
    assert "missing-csp" not in json_findings


def test_all_headers_present_yields_no_findings():
    ex = _exchange(
        url="https://x.test/",
        response_headers={
            "Content-Type": "text/html",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        },
    )
    assert check_missing_security_headers(ex) == []


# --- cookie_security ----------------------------------------------------
def test_cookie_missing_secure_on_https():
    ex = _exchange(url="https://x.test/", response_headers={"Set-Cookie": "session=abc; HttpOnly; SameSite=Lax"})
    findings = check_cookie_security(ex)
    assert any(f.rule_id == "cookie-missing-secure" for f in findings)


def test_cookie_missing_httponly():
    ex = _exchange(response_headers={"Set-Cookie": "session=abc; Secure; SameSite=Lax"})
    findings = check_cookie_security(ex)
    assert any(f.rule_id == "cookie-missing-httponly" for f in findings)


def test_cookie_missing_samesite():
    ex = _exchange(response_headers={"Set-Cookie": "session=abc; Secure; HttpOnly"})
    findings = check_cookie_security(ex)
    assert any(f.rule_id == "cookie-missing-samesite" for f in findings)


def test_cookie_samesite_none_without_secure():
    ex = _exchange(response_headers={"Set-Cookie": "session=abc; HttpOnly; SameSite=None"})
    findings = check_cookie_security(ex)
    assert any(f.rule_id == "cookie-samesite-none-without-secure" for f in findings)


def test_well_configured_cookie_yields_no_findings():
    ex = _exchange(url="https://x.test/", response_headers={"Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Strict"})
    assert check_cookie_security(ex) == []


def test_no_set_cookie_header_yields_no_findings():
    ex = _exchange(response_headers={})
    assert check_cookie_security(ex) == []


# --- cors_misconfiguration ----------------------------------------------
def test_cors_wildcard_with_credentials_is_high_severity():
    ex = _exchange(
        response_headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
    )
    findings = check_cors_misconfiguration(ex)
    assert findings[0].rule_id == "cors-wildcard-with-credentials"
    assert findings[0].severity == "high"


def test_cors_wildcard_without_credentials_is_informative():
    ex = _exchange(response_headers={"Access-Control-Allow-Origin": "*"})
    findings = check_cors_misconfiguration(ex)
    assert findings[0].rule_id == "cors-wildcard-origin"
    assert findings[0].confidence == "informative"


def test_cors_reflects_request_origin_is_potential():
    ex = _exchange(
        request_headers={"Origin": "https://atacante.test"},
        response_headers={"Access-Control-Allow-Origin": "https://atacante.test"},
    )
    findings = check_cors_misconfiguration(ex)
    assert findings[0].rule_id == "cors-reflects-request-origin"
    assert findings[0].confidence == "potential"


def test_no_cors_header_yields_no_findings():
    assert check_cors_misconfiguration(_exchange()) == []


# --- information_disclosure ----------------------------------------------
def test_server_header_with_version_is_flagged():
    ex = _exchange(response_headers={"Server": "Apache/2.4.49"})
    findings = check_information_disclosure(ex)
    assert any(f.rule_id == "server-banner-version" for f in findings)


def test_server_header_without_version_is_not_flagged():
    ex = _exchange(response_headers={"Server": "WebServer"})
    findings = check_information_disclosure(ex)
    assert not any(f.rule_id == "server-banner-version" for f in findings)


def test_x_powered_by_is_flagged():
    ex = _exchange(response_headers={"X-Powered-By": "PHP/8.1"})
    findings = check_information_disclosure(ex)
    assert any(f.rule_id == "x-powered-by-disclosure" for f in findings)


def test_stack_trace_marker_is_flagged():
    ex = _exchange(response_body="Traceback (most recent call last):\n  File ...")
    findings = check_information_disclosure(ex)
    assert any(f.rule_id == "stack-trace-exposed" for f in findings)


def test_clean_response_yields_no_findings():
    ex = _exchange(response_headers={}, response_body="todo bien")
    assert check_information_disclosure(ex) == []


# --- mixed_content ----------------------------------------------------
def test_mixed_content_detected_on_https_html():
    ex = _exchange(
        url="https://x.test/",
        response_headers={"Content-Type": "text/html"},
        response_body='<img src="http://cdn.inseguro.test/logo.png">',
    )
    findings = check_mixed_content(ex)
    assert len(findings) == 1
    assert findings[0].rule_id == "mixed-content"


def test_mixed_content_not_checked_on_http_page():
    ex = _exchange(
        url="http://x.test/",
        response_headers={"Content-Type": "text/html"},
        response_body='<img src="http://cdn.test/logo.png">',
    )
    assert check_mixed_content(ex) == []


def test_mixed_content_not_checked_on_non_html():
    ex = _exchange(
        url="https://x.test/data",
        response_headers={"Content-Type": "application/json"},
        response_body='{"src": "http://x.test/y"}',
    )
    assert check_mixed_content(ex) == []
