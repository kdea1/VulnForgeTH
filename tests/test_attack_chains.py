"""Pruebas de core.chains: agrupado por host y deteccion de los
patrones declarados en patterns.py, usando objetos simples en vez de
hallazgos reales de la base (duck-typing: solo hace falta rule_id,
category, severity, url)."""
from __future__ import annotations

from dataclasses import dataclass

from vulnforge.core.chains.engine import find_attack_chains
from vulnforge.core.chains.patterns import DEFAULT_PATTERNS


@dataclass
class _F:
    rule_id: str
    category: str
    severity: str
    url: str = "http://objetivo.test/algo"
    confidence: str = "potential"


def test_xss_plus_missing_httponly_on_same_host_is_a_chain():
    findings = [
        _F("reflected-xss", "xss", "high", url="http://objetivo.test/busqueda?q=x"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://objetivo.test/login"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    ids = {c.chain_id for c in chains}
    assert "xss-to-session-hijack" in ids
    chain = next(c for c in chains if c.chain_id == "xss-to-session-hijack")
    assert chain.host == "objetivo.test"
    assert chain.severity == "critical"
    assert len(chain.findings) == 2


def test_no_chain_when_pieces_are_on_different_hosts():
    findings = [
        _F("reflected-xss", "xss", "high", url="http://a.test/busqueda?q=x"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://b.test/login"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert chains == []


def test_no_chain_when_only_one_piece_is_present():
    findings = [_F("reflected-xss", "xss", "high")]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert chains == []


def test_cors_credentials_plus_idor_is_a_chain_only_when_credentials_reflected():
    # cors-reflects-request-origin con severidad "medium" (sin
    # credenciales) NO debe armar la cadena.
    findings_without_credentials = [
        _F("cors-reflects-request-origin", "cors", "medium", url="http://objetivo.test/api"),
        _F("id-manipulation-same-identity", "access-control", "medium", url="http://objetivo.test/api/user/1"),
    ]
    assert find_attack_chains(findings_without_credentials, DEFAULT_PATTERNS) == []

    # La misma combinacion, pero con severidad "high" (Access-Control-
    # Allow-Credentials: true de verdad) SI arma la cadena.
    findings_with_credentials = [
        _F("cors-reflects-request-origin", "cors", "high", url="http://objetivo.test/api"),
        _F("id-manipulation-same-identity", "access-control", "medium", url="http://objetivo.test/api/user/1"),
    ]
    chains = find_attack_chains(findings_with_credentials, DEFAULT_PATTERNS)
    assert any(c.chain_id == "cors-credentials-to-idor-exfil" for c in chains)


def test_cors_wildcard_with_credentials_also_counts():
    findings = [
        _F("cors-wildcard-with-credentials", "cors", "high", url="http://objetivo.test/api"),
        _F("authz-profile-access-difference", "access-control", "high", url="http://objetivo.test/api/user/1"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "cors-credentials-to-idor-exfil" for c in chains)


def test_sqli_plus_stack_trace_is_a_chain():
    findings = [
        _F("sqli-error-based", "sql-injection", "high", url="http://objetivo.test/producto?id=1"),
        _F("stack-trace-exposed", "information-disclosure", "medium", url="http://objetivo.test/error"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "sqli-with-error-disclosure" for c in chains)


def test_mass_assignment_plus_idor_is_a_chain():
    findings = [
        _F("mass-assignment-reflected", "mass-assignment", "high", url="http://objetivo.test/api/user/1"),
        _F("id-manipulation-same-identity", "access-control", "medium", url="http://objetivo.test/api/user/1"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "mass-assignment-to-privilege-escalation" for c in chains)


def test_crlf_injection_plus_cache_poisoning_is_a_chain():
    findings = [
        _F("crlf-injection", "crlf-injection", "high", url="http://objetivo.test/redirect?url=x"),
        _F("cache-poisoning-unkeyed-header", "cache-poisoning", "critical", url="http://objetivo.test/page"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "crlf-to-cache-poisoning" for c in chains)


def test_crlf_injection_plus_web_cache_deception_also_counts():
    findings = [
        _F("crlf-injection", "crlf-injection", "high", url="http://objetivo.test/redirect?url=x"),
        _F("web-cache-deception", "cache-poisoning", "high", url="http://objetivo.test/account.js"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "crlf-to-cache-poisoning" for c in chains)


def test_host_header_injection_plus_open_redirect_is_a_chain():
    findings = [
        _F("host-header-injection", "host-header-injection", "medium", url="http://objetivo.test/reset-password"),
        _F("open-redirect", "open-redirect", "medium", url="http://objetivo.test/go?url=x"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "host-header-injection-to-password-reset-poisoning" for c in chains)


def test_prototype_pollution_plus_reflected_xss_is_a_chain():
    findings = [
        _F("prototype-pollution-reflected", "prototype-pollution", "high", url="http://objetivo.test/api"),
        _F("reflected-xss", "xss", "high", url="http://objetivo.test/busqueda?q=x"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "prototype-pollution-to-xss" for c in chains)


def test_a_host_can_trigger_more_than_one_chain():
    findings = [
        _F("reflected-xss", "xss", "high", url="http://objetivo.test/busqueda"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://objetivo.test/login"),
        _F("sqli-error-based", "sql-injection", "high", url="http://objetivo.test/producto?id=1"),
        _F("stack-trace-exposed", "information-disclosure", "medium", url="http://objetivo.test/error"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    ids = {c.chain_id for c in chains}
    assert {"xss-to-session-hijack", "sqli-with-error-disclosure"} <= ids


def test_chain_confidence_is_the_weakest_member():
    # Un eslabon CONFIRMED y otro POTENTIAL -> la cadena es POTENTIAL.
    findings = [
        _F("reflected-xss", "xss", "high", url="http://objetivo.test/q", confidence="confirmed"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://objetivo.test/login",
           confidence="potential"),
    ]
    chain = next(
        c for c in find_attack_chains(findings, DEFAULT_PATTERNS) if c.chain_id == "xss-to-session-hijack"
    )
    assert chain.confidence == "potential"


def test_chain_confidence_is_confirmed_when_every_member_is_confirmed():
    findings = [
        _F("reflected-xss", "xss", "high", url="http://objetivo.test/q", confidence="confirmed"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://objetivo.test/login",
           confidence="confirmed"),
    ]
    chain = next(
        c for c in find_attack_chains(findings, DEFAULT_PATTERNS) if c.chain_id == "xss-to-session-hijack"
    )
    assert chain.confidence == "confirmed"


def test_chain_confidence_defaults_to_potential_without_a_confidence_attribute():
    # Objetos sin atributo 'confidence' (duck-typing) no deben romper el
    # motor: caen a POTENTIAL.
    @dataclass
    class _Bare:
        rule_id: str
        url: str

    findings = [
        _Bare("reflected-xss", "http://objetivo.test/q"),
        _Bare("cookie-missing-httponly", "http://objetivo.test/login"),
    ]
    chain = next(
        c for c in find_attack_chains(findings, DEFAULT_PATTERNS) if c.chain_id == "xss-to-session-hijack"
    )
    assert chain.confidence == "potential"


def test_registrable_domain_handles_multi_label_suffixes():
    from vulnforge.core.chains.engine import _registrable_domain

    assert _registrable_domain("app.objetivo.com") == "objetivo.com"
    assert _registrable_domain("api.objetivo.co.uk") == "objetivo.co.uk"
    assert _registrable_domain("objetivo.com") == "objetivo.com"
    assert _registrable_domain("localhost") == "localhost"


def test_subdomain_takeover_plus_sibling_cookie_is_a_cross_subdomain_chain():
    # Un takeover en assets.objetivo.test y una cookie debil en
    # app.objetivo.test (subdominios HERMANOS) forman una cadena de sitio,
    # que el agrupado por host exacto nunca podia ver.
    findings = [
        _F("subdomain-takeover-candidate", "subdomain_takeover", "critical",
           url="http://assets.objetivo.test/"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://app.objetivo.test/login"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    chain = next(c for c in chains if c.chain_id == "subdomain-takeover-to-session-theft")
    assert chain.host == "objetivo.test"  # el dominio registrable, no un host
    assert set(chain.hosts) == {"assets.objetivo.test", "app.objetivo.test"}


def test_no_cross_subdomain_chain_across_different_registrable_domains():
    findings = [
        _F("subdomain-takeover-candidate", "subdomain_takeover", "critical",
           url="http://assets.objetivo.test/"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://app.OTRO.test/login"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert all(c.chain_id != "subdomain-takeover-to-session-theft" for c in chains)


def test_cross_subdomain_pattern_does_not_fire_on_a_single_host():
    # cross_host_only: las dos piezas en el MISMO host no arman la cadena
    # de sitio (ese caso seria de otro patron, no cross-subdominio).
    findings = [
        _F("subdomain-takeover-candidate", "subdomain_takeover", "critical", url="http://app.objetivo.test/"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://app.objetivo.test/login"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert all(c.chain_id != "subdomain-takeover-to-session-theft" for c in chains)


def test_subdomain_takeover_plus_sibling_cors_credentials_is_a_chain():
    findings = [
        _F("subdomain-takeover-candidate", "subdomain_takeover", "critical", url="http://old.objetivo.test/"),
        _F("cors-reflects-request-origin", "cors", "high", url="http://api.objetivo.test/data"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert any(c.chain_id == "subdomain-takeover-to-cors-exfil" for c in chains)


def test_host_scope_pattern_still_requires_the_exact_same_host():
    # Un patron scope="host" (el XSS clasico) NO debe dispararse entre
    # subdominios hermanos: sigue exigiendo el mismo host exacto.
    findings = [
        _F("reflected-xss", "xss", "high", url="http://a.objetivo.test/q"),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://b.objetivo.test/login"),
    ]
    chains = find_attack_chains(findings, DEFAULT_PATTERNS)
    assert all(c.chain_id != "xss-to-session-hijack" for c in chains)


def test_chain_confidence_handles_enum_valued_confidence():
    # Los Finding reales guardan la confianza como enum (.value); el motor
    # debe desenvolverla igual que un string.
    from vulnforge.core.models import ConfidenceLevel

    findings = [
        _F("reflected-xss", "xss", "high", url="http://objetivo.test/q",
           confidence=ConfidenceLevel.HIGH_CONFIDENCE),
        _F("cookie-missing-httponly", "cookie-security", "medium", url="http://objetivo.test/login",
           confidence=ConfidenceLevel.CONFIRMED),
    ]
    chain = next(
        c for c in find_attack_chains(findings, DEFAULT_PATTERNS) if c.chain_id == "xss-to-session-hijack"
    )
    assert chain.confidence == "high_confidence"
