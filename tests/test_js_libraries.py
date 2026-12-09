"""Pruebas del analizador de librerias JS client-side vulnerables por
version (logica pura)."""
from __future__ import annotations

from vulnforge.core.jsanalysis.js_libraries import check_js_vulnerable_libraries

_HEADERS = {"Content-Type": "application/javascript"}


def test_detects_vulnerable_jquery_version():
    body = "/*! jQuery v1.8.3 | (c) jQuery Foundation and other contributors */"
    findings = check_js_vulnerable_libraries("GET", "https://x.test/jquery.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-vulnerable-library-jquery" for f in findings)
    finding = next(f for f in findings if f.rule_id == "js-vulnerable-library-jquery")
    assert finding.confidence == "potential"
    assert "1.8.3" in finding.evidence


def test_no_false_positive_on_patched_jquery_version():
    body = "/*! jQuery v3.7.1 | (c) jQuery Foundation and other contributors */"
    findings = check_js_vulnerable_libraries("GET", "https://x.test/jquery.js", _HEADERS, body, 1)
    assert findings == []


def test_angularjs_is_always_flagged_eol():
    body = "/* AngularJS v1.8.2 */"
    findings = check_js_vulnerable_libraries("GET", "https://x.test/angular.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-vulnerable-library-angularjs" for f in findings)


def test_detects_vulnerable_lodash_version():
    body = "// lodash v4.17.11"
    findings = check_js_vulnerable_libraries("GET", "https://x.test/lodash.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-vulnerable-library-lodash" for f in findings)


def test_no_false_positive_on_patched_lodash_version():
    body = "// lodash v4.17.21"
    findings = check_js_vulnerable_libraries("GET", "https://x.test/lodash.js", _HEADERS, body, 1)
    assert findings == []


def test_ignores_non_js_content():
    body = "/*! jQuery v1.8.3 */"
    findings = check_js_vulnerable_libraries(
        "GET", "https://x.test/data.json", {"Content-Type": "application/json"}, body, 1
    )
    assert findings == []


def test_unrecognized_library_produces_no_findings():
    body = "function add(a, b) { return a + b; }"
    findings = check_js_vulnerable_libraries("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert findings == []
