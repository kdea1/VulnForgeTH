"""Pruebas de la comparacion documentado-vs-observado (core.api.coverage)."""
from __future__ import annotations

import json

from vulnforge.core.api.coverage import compute_coverage, summarize_coverage
from vulnforge.core.api.openapi_importer import parse_openapi

SPEC_JSON = json.dumps(
    {
        "openapi": "3.0.0",
        "info": {"title": "API", "version": "1.0"},
        "servers": [{"url": "https://objetivo.test"}],
        "paths": {
            "/users": {"get": {"responses": {"200": {}}}},
            "/users/{id}": {"get": {"responses": {"200": {}}}},
            "/admin/debug": {"get": {"responses": {"200": {}}}},
        },
    }
)


def test_matches_tested_endpoint_with_concrete_path():
    spec = parse_openapi(SPEC_JSON)
    observed = [("GET", "https://objetivo.test/users/42")]
    entries = compute_coverage(spec, observed)

    tested_by_id = next(e for e in entries if e.path_template == "/users/{id}")
    assert tested_by_id.tested is True
    assert tested_by_id.documented is True


def test_documented_endpoint_without_traffic_is_untested():
    spec = parse_openapi(SPEC_JSON)
    entries = compute_coverage(spec, observed=[])
    assert all(e.tested is False for e in entries)
    assert all(e.documented is True for e in entries)


def test_detects_undocumented_shadow_endpoint():
    spec = parse_openapi(SPEC_JSON)
    observed = [("GET", "https://objetivo.test/internal/secret-route")]
    entries = compute_coverage(spec, observed)

    shadow = next(e for e in entries if e.path_template == "/internal/secret-route")
    assert shadow.documented is False
    assert shadow.tested is True


def test_summary_counts_match_entries():
    spec = parse_openapi(SPEC_JSON)
    observed = [
        ("GET", "https://objetivo.test/users"),
        ("GET", "https://objetivo.test/shadow-endpoint"),
    ]
    entries = compute_coverage(spec, observed)
    summary = summarize_coverage(entries)

    assert summary["documentados_probados"] == 1
    assert summary["documentados_sin_probar"] == 2  # /users/{id} y /admin/debug
    assert summary["no_documentados_pero_usados"] == 1


def test_method_mismatch_does_not_count_as_tested():
    spec = parse_openapi(SPEC_JSON)
    observed = [("POST", "https://objetivo.test/users")]  # el spec solo documenta GET
    entries = compute_coverage(spec, observed)

    users_entry = next(e for e in entries if e.path_template == "/users" and e.method == "GET")
    assert users_entry.tested is False
    # La solicitud POST observada aparece como no documentada.
    assert any(e.documented is False and e.method == "POST" for e in entries)
