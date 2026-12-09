"""Pruebas de core.cve.signatures: extraccion de producto+version desde
encabezados HTTP ya capturados, sin red."""
from __future__ import annotations

from vulnforge.core.cve.signatures import extract_tech_signals


def test_extracts_apache_version_from_server_header():
    signals = extract_tech_signals({"Server": "Apache/2.4.49 (Unix)"})
    assert len(signals) == 1
    assert signals[0].product == "Apache"
    assert signals[0].version == "2.4.49"
    assert signals[0].header_name == "server"


def test_extracts_multiple_products_from_a_single_header_value():
    signals = extract_tech_signals({"Server": "Apache/2.4.49 (Unix) PHP/7.4.3"})
    products = {(s.product, s.version) for s in signals}
    assert ("Apache", "2.4.49") in products
    assert ("PHP", "7.4.3") in products


def test_extracts_from_x_powered_by():
    signals = extract_tech_signals({"X-Powered-By": "Express/4.17.1"})
    assert len(signals) == 1
    assert signals[0].product == "Express"
    assert signals[0].version == "4.17.1"
    assert signals[0].header_name == "x-powered-by"


def test_handles_product_names_with_hyphens():
    signals = extract_tech_signals({"Server": "Microsoft-IIS/10.0"})
    assert len(signals) == 1
    assert signals[0].product == "Microsoft-IIS"
    assert signals[0].version == "10.0"


def test_returns_nothing_for_a_version_less_banner():
    signals = extract_tech_signals({"Server": "nginx"})
    assert signals == []


def test_is_case_insensitive_on_header_names():
    signals = extract_tech_signals({"SERVER": "nginx/1.18.0"})
    assert len(signals) == 1
    assert signals[0].product == "nginx"


def test_returns_nothing_for_empty_or_missing_headers():
    assert extract_tech_signals({}) == []
    assert extract_tech_signals(None) == []
