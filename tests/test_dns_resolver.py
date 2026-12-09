"""Pruebas del resolver DNS. Las de resolucion real usan dominios
reservados por la IANA/RFC 2606 para pruebas (example.com, *.invalid),
estables y pensados exactamente para este uso - no apuntan a
infraestructura de terceros no relacionada con pruebas.
"""
from __future__ import annotations

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager
from vulnforge.core.dnsrecon.resolver import resolve_domain


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="*", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules)


def test_out_of_scope_domain_is_never_queried():
    result = resolve_domain("example.com", _scope_manager(allow=False))
    assert result.blocked_reason != ""
    assert result.records == {}


@pytest.mark.network
def test_resolves_a_record_for_a_real_stable_domain():
    # example.com esta reservado por la IANA especificamente para
    # documentacion y pruebas (RFC 2606); siempre deberia responder.
    result = resolve_domain("example.com", _scope_manager(), record_types=("A",), timeout=8.0)
    assert result.blocked_reason == ""
    assert "A" in result.records
    assert len(result.records["A"]) > 0


@pytest.mark.network
def test_nxdomain_is_reported_as_an_error_not_a_crash():
    # El TLD .invalid esta reservado por RFC 2606 para que NUNCA resuelva.
    result = resolve_domain(
        "esto-no-existe-vulnforge-test.invalid", _scope_manager(), record_types=("A",), timeout=8.0
    )
    assert result.blocked_reason == ""
    assert "A" in result.errors
    assert "NXDOMAIN" in result.errors["A"] or "no existe" in result.errors["A"].lower()
