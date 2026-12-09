"""Pruebas del extractor heuristico de endpoints en JS (js_scanner.py)."""
from __future__ import annotations

from vulnforge.core.crawler.js_scanner import extract_endpoints_from_js


def test_extracts_absolute_and_relative_urls():
    js = '''
    const API = "https://api.objetivo.test/v1/users";
    fetch('/internal/config');
    '''
    endpoints = extract_endpoints_from_js(js)
    assert "https://api.objetivo.test/v1/users" in endpoints
    assert "/internal/config" in endpoints


def test_excludes_static_resource_extensions():
    js = '''
    const logo = "/assets/logo.png";
    const style = "/assets/main.css";
    const data = "/api/data";
    '''
    endpoints = extract_endpoints_from_js(js)
    assert "/assets/logo.png" not in endpoints
    assert "/assets/main.css" not in endpoints
    assert "/api/data" in endpoints


def test_deduplicates_results():
    js = 'const a = "/api/x"; const b = "/api/x";'
    endpoints = extract_endpoints_from_js(js)
    assert endpoints.count("/api/x") == 1


def test_no_endpoints_returns_empty_list():
    assert extract_endpoints_from_js("var x = 1;") == []
