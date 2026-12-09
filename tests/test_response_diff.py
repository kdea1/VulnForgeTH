"""Pruebas del comparador de respuestas (core.response_diff)."""
from __future__ import annotations

from vulnforge.core.repeater_history import RepeaterHistoryStore
from vulnforge.core.response_diff import compare_entries


def _entry(store, status=200, body="hola", headers=None):
    return store.add(
        tab_label="Request 1",
        method="GET",
        url="https://objetivo.test/",
        request_headers={},
        request_body="",
        status_code=status,
        response_headers=headers or {"Content-Type": "text/plain"},
        response_body=body,
        response_size=len(body),
        duration_ms=10.0,
    )


def test_identical_responses_report_no_differences():
    store = RepeaterHistoryStore()
    a = _entry(store)
    b = _entry(store)
    diff = compare_entries(a, b)
    assert diff.status_changed is False
    assert diff.body_identical is True
    assert diff.header_diffs == []
    assert diff.has_any_difference is False


def test_status_change_is_detected():
    store = RepeaterHistoryStore()
    a = _entry(store, status=200)
    b = _entry(store, status=403)
    diff = compare_entries(a, b)
    assert diff.status_changed is True
    assert diff.has_any_difference is True


def test_body_difference_produces_unified_diff():
    store = RepeaterHistoryStore()
    a = _entry(store, body="linea1\nlinea2\n")
    b = _entry(store, body="linea1\nlinea_cambiada\n")
    diff = compare_entries(a, b)
    assert diff.body_identical is False
    assert any("linea_cambiada" in line for line in diff.body_unified_diff)


def test_header_diff_detects_added_removed_and_changed():
    store = RepeaterHistoryStore()
    a = _entry(store, headers={"X-Common": "1", "X-Only-A": "yes"})
    b = _entry(store, headers={"X-Common": "2", "X-Only-B": "yes"})
    diff = compare_entries(a, b)

    keys_changed = {h.key for h in diff.header_diffs}
    assert "X-Common" in keys_changed
    assert "X-Only-A" in keys_changed
    assert "X-Only-B" in keys_changed

    common_diff = next(h for h in diff.header_diffs if h.key == "X-Common")
    assert common_diff.value_a == "1"
    assert common_diff.value_b == "2"


def test_size_delta_reflects_byte_difference():
    store = RepeaterHistoryStore()
    a = _entry(store, body="ab")
    b = _entry(store, body="abcdef")
    diff = compare_entries(a, b)
    assert diff.size_delta == 4


class _FakeHttpTransaction:
    """Imita los atributos de models.HttpTransaction que usa compare_entries,
    sin tocar la base de datos: sirve para probar que el comparador quedo
    generalizado y no atado a RepeaterEntry (que tiene .label, a diferencia
    de HttpTransaction)."""

    def __init__(self, id_, method, url, status_code, headers, body):
        self.id = id_
        self.method = method
        self.url = url
        self.status_code = status_code
        self.response_headers = headers
        self.response_body = body
        self.response_size = len(body)
        self.duration_ms = 12.0


def test_compare_entries_works_with_http_transaction_like_objects():
    a = _FakeHttpTransaction(1, "GET", "https://objetivo.test/a", 200, {"X-A": "1"}, "hola")
    b = _FakeHttpTransaction(2, "GET", "https://objetivo.test/b", 500, {"X-A": "2"}, "chau")
    diff = compare_entries(a, b)
    assert diff.status_changed is True
    assert diff.body_identical is False
    assert diff.has_any_difference is True


def test_compare_entries_builds_a_label_when_there_is_none():
    a = _FakeHttpTransaction(7, "GET", "https://objetivo.test/x", 200, {}, "x")
    b = _FakeHttpTransaction(8, "POST", "https://objetivo.test/y", 200, {}, "y")
    diff = compare_entries(a, b)
    joined = "\n".join(diff.body_unified_diff)
    assert "#7 GET https://objetivo.test/x" in joined
    assert "#8 POST https://objetivo.test/y" in joined
