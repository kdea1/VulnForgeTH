"""Pruebas del analisis de JWT (core.scanner.jwt_analysis): decodificar
sin verificar, detectar alg=none, confirmar un secreto HMAC debil por
re-firma real (no solo "parece debil"), exp ausente/vencido, y claims
sensibles en claro - todo sobre tokens construidos aqui mismo con
`hmac`/`base64`, sin ninguna libreria externa de JWT (consistente con
el resto del proyecto, que no agrega dependencias nuevas sin motivo).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.jwt_analysis import (
    check_jwt_vulnerabilities,
    decode_jwt_unverified,
    find_jwt_candidates,
    find_weak_hmac_secret,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict, payload: dict, secret: str | None, alg: str = "HS256") -> str:
    header_b64 = _b64url(json.dumps(header).encode())
    payload_b64 = _b64url(json.dumps(payload).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if alg == "none" or secret is None:
        return f"{header_b64}.{payload_b64}."
    hasher = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    signature = hmac.new(secret.encode("utf-8"), signing_input, hasher).digest()
    return f"{header_b64}.{payload_b64}.{_b64url(signature)}"


def _exchange(authorization: str = "", body: str = "", set_cookie: str = "") -> PassiveExchange:
    return PassiveExchange(
        transaction_id=1, method="GET", url="http://objetivo.test/api",
        request_headers={"Authorization": authorization} if authorization else {},
        response_headers={"Set-Cookie": set_cookie} if set_cookie else {},
        response_body=body, status_code=200,
    )


# --- decode / find candidates -----------------------------------------

def test_find_jwt_candidates_extracts_token_from_surrounding_text():
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "irrelevant")
    found = find_jwt_candidates(f"Bearer {token}")
    assert found == [token]


def test_decode_jwt_unverified_reads_header_and_payload():
    token = _make_jwt({"alg": "HS256"}, {"sub": "42", "role": "admin"}, "whatever")
    decoded = decode_jwt_unverified(token)
    assert decoded.header["alg"] == "HS256"
    assert decoded.payload["role"] == "admin"


def test_decode_jwt_unverified_rejects_malformed_token():
    assert decode_jwt_unverified("no.es.un.jwt.valido") is None
    assert decode_jwt_unverified("solo-un-segmento") is None
    assert decode_jwt_unverified("not-base64.not-base64.sig") is None


# --- alg=none -----------------------------------------------------------

def test_alg_none_token_is_flagged_critical():
    token = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "exp": int(time.time()) + 3600}, None, alg="none")
    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    rule_ids = {f.rule_id for f in findings}
    assert "jwt-alg-none" in rule_ids
    alg_finding = next(f for f in findings if f.rule_id == "jwt-alg-none")
    assert alg_finding.severity == "critical"
    assert alg_finding.confidence == "confirmed"


# --- secreto HMAC debil ---------------------------------------------------

def test_weak_hmac_secret_is_confirmed_by_resigning():
    token = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": int(time.time()) + 3600}, "secret")
    found_secret = find_weak_hmac_secret(token)
    assert found_secret == "secret"

    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    weak = next((f for f in findings if f.rule_id == "jwt-weak-hmac-secret"), None)
    assert weak is not None
    assert weak.severity == "critical"
    assert weak.confidence == "confirmed"
    assert "secret" in weak.evidence


def test_strong_random_secret_is_not_flagged_as_weak():
    token = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": int(time.time()) + 3600}, "a9f8c7b6e5d4c3b2a1908f7e6d5c4b3a")
    assert find_weak_hmac_secret(token) is None
    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    assert not any(f.rule_id == "jwt-weak-hmac-secret" for f in findings)
    assert not any(f.rule_id == "jwt-alg-none" for f in findings)


# --- exp ausente / vencido ------------------------------------------------

def test_token_without_exp_is_flagged_low_informative():
    token = _make_jwt({"alg": "HS256"}, {"sub": "1"}, "a9f8c7b6e5d4c3b2a1908f7e6d5c4b3a")
    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    no_exp = next(f for f in findings if f.rule_id == "jwt-no-expiration")
    assert no_exp.severity == "low"
    assert no_exp.confidence == "informative"


def test_expired_token_is_flagged_medium_potential():
    token = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": int(time.time()) - 3600}, "a9f8c7b6e5d4c3b2a1908f7e6d5c4b3a")
    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    expired = next(f for f in findings if f.rule_id == "jwt-expired-but-sent")
    assert expired.severity == "medium"
    assert expired.confidence == "potential"


def test_token_with_future_exp_is_not_flagged_as_expired():
    token = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": int(time.time()) + 3600}, "a9f8c7b6e5d4c3b2a1908f7e6d5c4b3a")
    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    assert not any(f.rule_id == "jwt-expired-but-sent" for f in findings)


# --- claims sensibles -----------------------------------------------------

def test_sensitive_claim_in_payload_is_flagged():
    token = _make_jwt(
        {"alg": "HS256"}, {"sub": "1", "exp": int(time.time()) + 3600, "password": "hunter2"},
        "a9f8c7b6e5d4c3b2a1908f7e6d5c4b3a",
    )
    findings = check_jwt_vulnerabilities(_exchange(authorization=f"Bearer {token}"))
    sensitive = next(f for f in findings if f.rule_id == "jwt-sensitive-claim")
    assert "password" in sensitive.evidence


# --- deteccion en otros lugares del trafico, no solo Authorization -------

def test_jwt_is_also_detected_in_set_cookie_and_response_body():
    token = _make_jwt({"alg": "none"}, {"sub": "1"}, None, alg="none")
    findings_cookie = check_jwt_vulnerabilities(_exchange(set_cookie=f"session={token}; Path=/"))
    assert any(f.rule_id == "jwt-alg-none" for f in findings_cookie)

    findings_body = check_jwt_vulnerabilities(_exchange(body=f'{{"access_token": "{token}"}}'))
    assert any(f.rule_id == "jwt-alg-none" for f in findings_body)


def test_clean_transaction_without_any_jwt_produces_no_findings():
    findings = check_jwt_vulnerabilities(_exchange(body='{"hello": "world"}'))
    assert findings == []


def test_duplicate_token_in_multiple_places_is_analyzed_only_once():
    token = _make_jwt({"alg": "none"}, {"sub": "1"}, None, alg="none")
    exchange = _exchange(authorization=f"Bearer {token}", body=f'{{"t": "{token}"}}')
    findings = check_jwt_vulnerabilities(exchange)
    assert sum(1 for f in findings if f.rule_id == "jwt-alg-none") == 1
