"""Pruebas de core.auth.profile_builder: construccion de encabezados
por tipo de autenticacion."""
from __future__ import annotations

import base64

import pytest

from vulnforge.core.auth.profile_builder import build_auth_headers


def test_none_yields_empty_headers():
    assert build_auth_headers("none", "cualquier-cosa") == {}


def test_cookie_sets_cookie_header():
    headers = build_auth_headers("cookie", "session=abc123")
    assert headers == {"Cookie": "session=abc123"}


def test_bearer_adds_prefix():
    headers = build_auth_headers("bearer", "mi-token")
    assert headers == {"Authorization": "Bearer mi-token"}


def test_basic_encodes_base64():
    headers = build_auth_headers("basic", "admin:1234")
    expected = base64.b64encode(b"admin:1234").decode("ascii")
    assert headers == {"Authorization": f"Basic {expected}"}


def test_custom_header_uses_given_name():
    headers = build_auth_headers("custom_header", "valor-secreto", custom_header_name="X-Api-Key")
    assert headers == {"X-Api-Key": "valor-secreto"}


def test_empty_value_yields_empty_headers_regardless_of_type():
    assert build_auth_headers("bearer", "") == {}


def test_unknown_type_raises():
    with pytest.raises(ValueError):
        build_auth_headers("inventado", "x")
