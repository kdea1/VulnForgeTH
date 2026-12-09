"""Pruebas del analizador de secretos en JS (logica pura)."""
from __future__ import annotations

from vulnforge.core.jsanalysis.js_secrets import check_js_secrets


def test_detects_aws_access_key():
    body = 'var cfg = {key: "AKIAABCDEFGHIJKLMNOP"};'
    findings = check_js_secrets("GET", "https://x.test/app.js", {"Content-Type": "application/javascript"}, body, 1)
    assert any(f.rule_id == "js-secret-aws-access-key-id" for f in findings)
    assert all(f.confidence == "potential" for f in findings)  # nunca "confirmed"


def test_detects_google_api_key():
    body = 'const key = "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY";'
    findings = check_js_secrets("GET", "https://x.test/app.js", {"Content-Type": "application/javascript"}, body, 1)
    assert any(f.rule_id == "js-secret-google-api-key" for f in findings)


def test_detects_generic_api_key_assignment():
    body = 'const apiKey = "sk_live_abcdefghijklmnop1234";'
    findings = check_js_secrets("GET", "https://x.test/app.js", {"Content-Type": "application/javascript"}, body, 1)
    assert any(f.rule_id == "js-secret-generic-api-key-assignment" for f in findings)


def test_detects_private_key_block():
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----"
    findings = check_js_secrets("GET", "https://x.test/app.js", {"Content-Type": "application/javascript"}, body, 1)
    assert any(f.rule_id == "js-secret-private-key-block" for f in findings)


def test_detects_sourcemap_reference():
    body = "console.log(1);\n//# sourceMappingURL=app.min.js.map"
    findings = check_js_secrets("GET", "https://x.test/app.min.js", {"Content-Type": "application/javascript"}, body, 1)
    assert any(f.rule_id == "js-sourcemap-reference" for f in findings)


def test_ignores_non_js_content():
    body = 'var cfg = {key: "AKIAABCDEFGHIJKLMNOP"};'
    findings = check_js_secrets("GET", "https://x.test/data.json", {"Content-Type": "application/json"}, body, 1)
    assert findings == []


def test_detects_js_by_url_extension_even_without_content_type():
    body = 'var cfg = {key: "AKIAABCDEFGHIJKLMNOP"};'
    findings = check_js_secrets("GET", "https://x.test/app.js", {}, body, 1)
    assert len(findings) >= 1


def test_clean_js_yields_no_findings():
    body = "function add(a, b) { return a + b; }"
    findings = check_js_secrets("GET", "https://x.test/app.js", {"Content-Type": "application/javascript"}, body, 1)
    assert findings == []


def test_evidence_truncates_long_matches():
    fake_key = "sk_" + "live_" + "abcdefghijklmnopqrstuvwxyz123456"
    body = f'const apiKey = "{fake_key}";'
    findings = check_js_secrets("GET", "https://x.test/app.js", {"Content-Type": "application/javascript"}, body, 1)
    generic = next(f for f in findings if f.rule_id == "js-secret-generic-api-key-assignment")
    assert fake_key not in generic.evidence
    assert "..." in generic.evidence
