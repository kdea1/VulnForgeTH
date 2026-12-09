"""Pruebas del almacen de historial del Repeater (compartido entre pestanas)."""
from __future__ import annotations

from vulnforge.core.repeater_history import RepeaterHistoryStore


def _add(store: RepeaterHistoryStore, tab_label="Request 1", status=200):
    return store.add(
        tab_label=tab_label,
        method="GET",
        url="https://objetivo.test/",
        request_headers={"A": "1"},
        request_body="",
        status_code=status,
        response_headers={"Content-Type": "application/json"},
        response_body='{"x": 1}',
        response_size=8,
        duration_ms=12.5,
    )


def test_add_assigns_incrementing_ids():
    store = RepeaterHistoryStore()
    e1 = _add(store)
    e2 = _add(store)
    assert e2.id > e1.id


def test_get_returns_none_for_unknown_id():
    store = RepeaterHistoryStore()
    assert store.get(999999) is None


def test_list_returns_entries_sorted_by_id():
    store = RepeaterHistoryStore()
    _add(store)
    _add(store)
    ids = [e.id for e in store.list()]
    assert ids == sorted(ids)


def test_list_for_tab_filters_by_label():
    store = RepeaterHistoryStore()
    _add(store, tab_label="Request 1")
    _add(store, tab_label="Request 2")
    _add(store, tab_label="Request 1")
    assert len(store.list_for_tab("Request 1")) == 2
    assert len(store.list_for_tab("Request 2")) == 1


def test_entry_label_includes_status_and_tab():
    store = RepeaterHistoryStore()
    entry = _add(store, status=404)
    assert "404" in entry.label
    assert "Request 1" in entry.label


def test_clear_empties_store():
    store = RepeaterHistoryStore()
    _add(store)
    store.clear()
    assert store.list() == []
