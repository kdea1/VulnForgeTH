"""Pruebas de core.filters (HTTP History y Vulnerabilidades)."""
from __future__ import annotations

from dataclasses import dataclass

from vulnforge.core.filters import (
    AUTO_ASSIGNED_STATUSES,
    FindingFilter,
    TransactionFilter,
    enum_value,
    matches_finding,
    matches_transaction,
    status_class,
)
from vulnforge.core.models import FindingStatus, Severity


@dataclass
class _Tx:
    method: str = "GET"
    url: str = "https://app.objetivo.test/login"
    status_code: int | None = 200
    error: str = ""
    source: str = "proxy"
    request_body: str = ""
    response_body: str = ""


@dataclass
class _F:
    title: str = "Posible XSS reflejado en q"
    rule_id: str = "reflected-xss"
    category: str = "xss"
    url: str = "https://app.objetivo.test/buscar?q=1"
    method: str = "GET"
    evidence: str = "payload reflejado"
    analyst_notes: str = ""
    severity: object = Severity.HIGH
    status: object = FindingStatus.NEW
    engine: str = "active"


def test_status_class():
    assert status_class(204) == "2xx"
    assert status_class(302) == "3xx"
    assert status_class(404) == "4xx"
    assert status_class(503) == "5xx"
    assert status_class(None) == "error"
    assert status_class(200, "timeout") == "error"


def test_empty_transaction_filter_matches_everything():
    flt = TransactionFilter()
    assert not flt.is_active()
    assert matches_transaction(_Tx(), flt)


def test_text_search_is_case_insensitive_and_requires_all_words():
    assert matches_transaction(_Tx(), TransactionFilter(text="LOGIN"))
    assert matches_transaction(_Tx(), TransactionFilter(text="objetivo login"))
    assert not matches_transaction(_Tx(), TransactionFilter(text="login admin"))


def test_bodies_are_only_searched_when_asked():
    tx = _Tx(response_body='{"token": "secreto123"}')
    assert not matches_transaction(tx, TransactionFilter(text="secreto123"))
    assert matches_transaction(tx, TransactionFilter(text="secreto123", include_bodies=True))


def test_transaction_method_status_source_and_host_filters():
    tx = _Tx(method="POST", status_code=500, source="repeater", url="https://api.otro.test/x")
    assert matches_transaction(tx, TransactionFilter(methods={"POST"}))
    assert not matches_transaction(tx, TransactionFilter(methods={"GET"}))
    assert matches_transaction(tx, TransactionFilter(status="5xx"))
    assert not matches_transaction(tx, TransactionFilter(status="2xx"))
    assert matches_transaction(tx, TransactionFilter(source="repeater"))
    assert not matches_transaction(tx, TransactionFilter(source="proxy"))
    assert matches_transaction(tx, TransactionFilter(host="otro"))
    assert not matches_transaction(tx, TransactionFilter(host="objetivo"))


def test_failed_requests_match_the_error_status_class():
    assert matches_transaction(_Tx(status_code=None, error="timeout"), TransactionFilter(status="error"))


def test_finding_filter_by_severity_works_with_enums_and_plain_strings():
    assert matches_finding(_F(), FindingFilter(severities={"high"}))
    assert not matches_finding(_F(), FindingFilter(severities={"low"}))
    assert matches_finding(_F(severity="high"), FindingFilter(severities={"high", "critical"}))


def test_active_status_hides_findings_discarded_by_the_analyst():
    flt = FindingFilter(status="active")
    assert matches_finding(_F(), flt)
    assert not matches_finding(_F(status=FindingStatus.FALSE_POSITIVE), flt)
    assert not matches_finding(_F(status=FindingStatus.IGNORED), flt)
    assert matches_finding(_F(status=FindingStatus.FALSE_POSITIVE), FindingFilter(status="false_positive"))


def test_active_status_still_shows_regressed_findings():
    # Una regresion (algo que se dio por corregido y volvio) sigue siendo
    # vigente - NO deberia esconderse junto con descartados/resueltos.
    flt = FindingFilter(status="active")
    assert matches_finding(_F(status=FindingStatus.REGRESSED), flt)
    assert matches_finding(_F(status=FindingStatus.REGRESSED), FindingFilter(status="regressed"))
    assert not matches_finding(_F(status=FindingStatus.RESOLVED), FindingFilter(status="regressed"))


def test_enum_value_unwraps_enums_and_passes_through_plain_strings():
    assert enum_value(FindingStatus.NEW) == "new"
    assert enum_value("new") == "new"
    assert enum_value(None) == ""
    assert enum_value("") == ""


def test_auto_assigned_statuses_are_new_and_regressed_only():
    # Son los dos estados que el sistema asigna solo (nunca una decision
    # final del analista) - usados por heuristicas de sugerencia en bloque
    # como core.triage.noise_suppression para no reimplementar su propio
    # criterio de "sin revisar".
    assert AUTO_ASSIGNED_STATUSES == {"new", "regressed", ""}
    for analyst_status in ("confirmed_by_analyst", "false_positive", "ignored", "resolved"):
        assert analyst_status not in AUTO_ASSIGNED_STATUSES


def test_finding_text_search_covers_rule_url_and_evidence():
    assert matches_finding(_F(), FindingFilter(text="reflected-xss"))
    assert matches_finding(_F(), FindingFilter(text="buscar"))
    assert matches_finding(_F(), FindingFilter(text="payload xss"))
    assert not matches_finding(_F(), FindingFilter(text="sqli"))


def test_finding_engine_and_host_filters():
    assert matches_finding(_F(), FindingFilter(engine="active", host="app.objetivo"))
    assert not matches_finding(_F(), FindingFilter(engine="passive"))
    assert not matches_finding(_F(), FindingFilter(host="otro.test"))
