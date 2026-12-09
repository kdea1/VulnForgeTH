"""Pruebas del mapeo OWASP/CWE de los hallazgos."""
from __future__ import annotations

import re

import pytest

from vulnforge.core.classification import OWASP_2021, classify, owasp_coverage

# Todos los rule_id que la herramienta produce de verdad (verificados
# contra el codigo). Si se agrega una regla nueva sin clasificarla, el
# test de abajo falla y obliga a decidir su CWE/OWASP.
KNOWN_RULE_IDS = [
    "sqli-error-based", "sqli-boolean-based", "reflected-xss", "stored-xss",
    "command-injection-time-based", "ssti", "path-traversal",
    "xxe-confirmed-via-local-collaborator", "id-manipulation-same-identity",
    "authz-profile-access-difference", "cors-wildcard-with-credentials",
    "cors-reflects-request-origin", "cors-wildcard-origin",
    "ssrf-confirmed-via-local-collaborator", "missing-hsts", "missing-csp",
    "missing-frame-protection", "missing-x-content-type-options",
    "missing-referrer-policy", "mixed-content", "graphql-introspection-enabled",
    "HTTP_REQUEST_SMUGGLING_CL_TE", "HTTP_REQUEST_SMUGGLING_TE_CL",
    "cookie-missing-secure", "cookie-missing-httponly", "cookie-missing-samesite",
    "cookie-samesite-none-without-secure", "tls-weak-protocol-version",
    "tls-certificate-expired", "tls-certificate-expiring-soon",
    "tls-certificate-not-trusted", "tls-certificate-self-signed",
    "api-sensitive-json-key-exposed", "server-banner-version",
    "x-powered-by-disclosure", "stack-trace-exposed", "js-sourcemap-reference",
]
DYNAMIC_RULE_IDS = ["cve-correlation-cve-2021-41773", "js-secret-aws-access-key-id"]

_CWE_RE = re.compile(r"^CWE-\d+$")


@pytest.mark.parametrize("rule_id", KNOWN_RULE_IDS + DYNAMIC_RULE_IDS)
def test_every_known_rule_is_classified(rule_id):
    c = classify(rule_id)
    assert c is not None, f"rule_id sin clasificar: {rule_id}"
    assert _CWE_RE.match(c.cwe_id), c.cwe_id
    assert c.owasp_id in OWASP_2021
    assert c.cwe_name
    assert c.owasp_name.startswith(c.owasp_id)


def test_unmapped_rule_returns_none_not_a_guess():
    assert classify("algo-que-no-existe") is None
    assert classify("") is None


def test_injection_and_access_control_land_in_the_right_category():
    assert classify("sqli-error-based").owasp_id == "A03"
    assert classify("reflected-xss").cwe_id == "CWE-79"
    assert classify("id-manipulation-same-identity").owasp_id == "A01"
    assert classify("ssrf-confirmed-via-local-collaborator").owasp_id == "A10"
    assert classify("cve-correlation-cve-2024-1234").owasp_id == "A06"


def test_owasp_coverage_counts_all_categories_and_unmapped():
    cov = owasp_coverage(["sqli-error-based", "reflected-xss", "id-manipulation-same-identity", "raro"])
    assert cov["A03"] == 2  # sqli + xss
    assert cov["A01"] == 1  # idor
    assert cov["A10"] == 0  # presente aunque en cero
    assert cov["sin_clasificar"] == 1
    assert set(OWASP_2021).issubset(cov)
