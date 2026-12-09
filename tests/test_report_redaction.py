"""Pruebas de la redaccion de secretos en texto de evidencia antes de
entrar a un informe."""
from __future__ import annotations

from vulnforge.core.reports.redaction import redact_evidence_text


def test_redacts_set_cookie_value():
    text = "Set-Cookie: session=abc123xyz; Path=/"
    redacted = redact_evidence_text(text)
    assert "abc123xyz" not in redacted
    assert "Set-Cookie: session=***REDACTED***" in redacted


def test_redacts_bearer_token():
    text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.payload"
    redacted = redact_evidence_text(text)
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "***REDACTED***" in redacted


def test_redacts_json_style_password_field():
    text = '{"username": "demo", "password": "hunter2"}'
    redacted = redact_evidence_text(text)
    assert "hunter2" not in redacted
    assert "demo" in redacted  # el username no es sensible, se conserva


def test_redacts_query_string_style_token():
    text = "GET /api?token=abcdef123456&page=1"
    redacted = redact_evidence_text(text)
    assert "abcdef123456" not in redacted
    assert "page=1" in redacted


def test_leaves_unrelated_text_untouched():
    text = "No se encontro el encabezado Content-Security-Policy."
    assert redact_evidence_text(text) == text


def test_empty_string_returns_empty():
    assert redact_evidence_text("") == ""
