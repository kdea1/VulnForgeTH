"""Pruebas de extraccion/mutacion de puntos de inyeccion (logica pura)."""
from __future__ import annotations

import json

from vulnforge.core.scanner.active.injection_points import apply_payload, extract_injection_points


def test_extracts_query_params():
    points = extract_injection_points("GET", "https://x.test/search?q=hola&page=1", {}, "")
    names = {p.name for p in points}
    assert names == {"q", "page"}
    assert all(p.location == "query" for p in points)


def test_extracts_form_body_params():
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    points = extract_injection_points("POST", "https://x.test/login", headers, "user=admin&pass=1234")
    names = {p.name for p in points}
    assert names == {"user", "pass"}
    assert all(p.location == "form" for p in points)


def test_extracts_json_body_leaf_values():
    headers = {"Content-Type": "application/json"}
    body = json.dumps({"user": "admin", "address": {"city": "Lima"}})
    points = extract_injection_points("POST", "https://x.test/api", headers, body)
    names = {p.name for p in points}
    assert "user" in names
    assert "address.city" in names
    assert all(p.location == "json" for p in points)


def test_no_body_params_without_matching_content_type():
    points = extract_injection_points("POST", "https://x.test/api", {}, "user=admin")
    assert points == []


def test_apply_payload_on_query_param():
    url, headers, body = apply_payload(
        "https://x.test/search?q=hola&page=1", {}, "",
        next(p for p in extract_injection_points("GET", "https://x.test/search?q=hola&page=1", {}, "") if p.name == "q"),
        "PAYLOAD",
    )
    assert "q=PAYLOAD" in url
    assert "page=1" in url


def test_apply_payload_on_form_param():
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    points = extract_injection_points("POST", "https://x.test/login", headers, "user=admin&pass=1234")
    user_point = next(p for p in points if p.name == "user")
    _url, _headers, new_body = apply_payload("https://x.test/login", headers, "user=admin&pass=1234", user_point, "PAYLOAD")
    assert "user=PAYLOAD" in new_body
    assert "pass=1234" in new_body


def test_apply_payload_on_json_leaf():
    headers = {"Content-Type": "application/json"}
    body = json.dumps({"user": "admin", "address": {"city": "Lima"}})
    points = extract_injection_points("POST", "https://x.test/api", headers, body)
    city_point = next(p for p in points if p.name == "address.city")
    _url, _headers, new_body = apply_payload("https://x.test/api", headers, body, city_point, "PAYLOAD")
    parsed = json.loads(new_body)
    assert parsed["address"]["city"] == "PAYLOAD"
    assert parsed["user"] == "admin"  # el resto del JSON no se altera
