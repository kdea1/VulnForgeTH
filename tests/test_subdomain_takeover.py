"""Pruebas de deteccion de Subdomain Takeover (core.dnsrecon.takeover).

`resolve_domain` se reemplaza con monkeypatch (no se hace una consulta
DNS real) para que las pruebas sean deterministas y rapidas; la
verificacion HTTP SI se ejercita de verdad con `httpx.MockTransport`
(mismo patron que core.integrations.tickets), para probar la logica
real de huella de texto, no solo que la funcion "diga que funciona".
"""
from __future__ import annotations

import httpx
import pytest

from vulnforge.core.dnsrecon.resolver import DnsLookupResult
from vulnforge.core.dnsrecon.takeover import (
    _match_fingerprint_provider,
    check_subdomain_takeover,
)
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="objetivo.test", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules)


# --- Unidad: reconocimiento de proveedores por fragmento de CNAME -----

def test_recognizes_github_pages():
    assert _match_fingerprint_provider("foo.github.io") == ("GitHub Pages", "there isn't a github pages site here")


def test_recognizes_s3():
    assert _match_fingerprint_provider("mybucket.s3.amazonaws.com")[0] == "Amazon S3"


def test_unknown_cname_returns_none():
    assert _match_fingerprint_provider("interno.objetivo.test") is None


# --- check_subdomain_takeover --------------------------------------------

def test_out_of_scope_domain_is_blocked(monkeypatch):
    result = check_subdomain_takeover("objetivo.test", _scope_manager(allow=False))
    assert result.candidate is None
    assert "alcance" in result.note.lower()


def test_no_cname_record_is_reported(monkeypatch):
    monkeypatch.setattr(
        "vulnforge.core.dnsrecon.takeover.resolve_domain",
        lambda *a, **k: DnsLookupResult(domain="objetivo.test", records={"CNAME": []}),
    )
    result = check_subdomain_takeover("objetivo.test", _scope_manager())
    assert result.candidate is None
    assert "no tiene registro cname" in result.note.lower()


def test_cname_to_unknown_provider_is_reported_without_candidate(monkeypatch):
    monkeypatch.setattr(
        "vulnforge.core.dnsrecon.takeover.resolve_domain",
        lambda *a, **k: DnsLookupResult(domain="objetivo.test", records={"CNAME": ["interno.objetivo.test"]}),
    )
    result = check_subdomain_takeover("objetivo.test", _scope_manager())
    assert result.candidate is None
    assert "proveedor conocido" in result.note.lower()


def test_detects_real_takeover_candidate_with_matching_fingerprint(monkeypatch):
    monkeypatch.setattr(
        "vulnforge.core.dnsrecon.takeover.resolve_domain",
        lambda *a, **k: DnsLookupResult(domain="objetivo.test", records={"CNAME": ["viejo-proyecto.github.io"]}),
    )
    transport = httpx.MockTransport(
        lambda req: httpx.Response(404, text="There isn't a GitHub Pages site here.")
    )
    result = check_subdomain_takeover("objetivo.test", _scope_manager(), transport=transport)

    assert result.candidate is not None
    assert result.candidate.provider == "GitHub Pages"
    assert result.candidate.cname == "viejo-proyecto.github.io"
    assert "no se intento reclamar" in result.note.lower()


def test_no_false_positive_when_resource_is_properly_claimed(monkeypatch):
    monkeypatch.setattr(
        "vulnforge.core.dnsrecon.takeover.resolve_domain",
        lambda *a, **k: DnsLookupResult(domain="objetivo.test", records={"CNAME": ["proyecto-activo.github.io"]}),
    )
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, text="<html><body>Mi sitio real, andando perfecto</body></html>")
    )
    result = check_subdomain_takeover("objetivo.test", _scope_manager(), transport=transport)
    assert result.candidate is None


def test_network_error_contacting_the_cname_is_reported_without_crashing(monkeypatch):
    monkeypatch.setattr(
        "vulnforge.core.dnsrecon.takeover.resolve_domain",
        lambda *a, **k: DnsLookupResult(domain="objetivo.test", records={"CNAME": ["viejo-proyecto.github.io"]}),
    )

    def _raise(request):
        raise httpx.ConnectError("no se pudo conectar", request=request)

    transport = httpx.MockTransport(_raise)
    result = check_subdomain_takeover("objetivo.test", _scope_manager(), transport=transport)
    assert result.candidate is None
    assert "no se pudo contactar" in result.note.lower()
