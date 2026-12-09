"""Pruebas del analizador de sinks peligrosos en JS (logica pura)."""
from __future__ import annotations

from vulnforge.core.jsanalysis.js_sinks import check_js_dangerous_sinks

_HEADERS = {"Content-Type": "application/javascript"}


def test_detects_eval():
    body = "function run(code) { eval(code); }"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-sink-eval" for f in findings)
    assert all(f.confidence == "informative" for f in findings if f.rule_id != "js-postmessage-no-origin-check")


def test_detects_function_constructor():
    body = "var f = new Function('a', 'return a + 1');"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-sink-function-constructor" for f in findings)


def test_detects_document_write():
    body = "document.write('<div>' + userInput + '</div>');"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-sink-document-write" for f in findings)


def test_detects_inner_html_assignment():
    body = "el.innerHTML = userSuppliedHtml;"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-sink-inner-html-assignment" for f in findings)


def test_does_not_flag_innerhtml_cleared_with_empty_string_literal():
    body = "el.innerHTML = '';"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert not any(f.rule_id == "js-sink-inner-html-assignment" for f in findings)


def test_detects_dangerously_set_inner_html():
    body = "<div dangerouslySetInnerHTML={{__html: data}} />"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-sink-dangerously-set-inner-html" for f in findings)


def test_detects_postmessage_listener_without_origin_check():
    body = "window.addEventListener('message', function(event) { doSomething(event.data); });"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert any(f.rule_id == "js-postmessage-no-origin-check" for f in findings)
    finding = next(f for f in findings if f.rule_id == "js-postmessage-no-origin-check")
    assert finding.confidence == "potential"
    assert finding.severity == "medium"


def test_no_false_positive_when_postmessage_listener_checks_origin():
    body = (
        "window.addEventListener('message', function(event) {"
        "  if (event.origin !== 'https://trusted.example.com') return;"
        "  doSomething(event.data);"
        "});"
    )
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert not any(f.rule_id == "js-postmessage-no-origin-check" for f in findings)


def test_ignores_non_js_content():
    body = "eval(code); el.innerHTML = x;"
    findings = check_js_dangerous_sinks("GET", "https://x.test/data.json", {"Content-Type": "application/json"}, body, 1)
    assert findings == []


def test_clean_file_produces_no_findings():
    body = "function add(a, b) { return a + b; }"
    findings = check_js_dangerous_sinks("GET", "https://x.test/app.js", _HEADERS, body, 1)
    assert findings == []
