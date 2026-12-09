"""Pruebas de core.cve.correlator: agrupado por transaccion, dedup de
consultas por (producto, version) y manejo de errores de red - todo con
un `query_fn` inyectado (sin red real; eso se prueba aparte en
test_cve_nvd_client.py)."""
from __future__ import annotations

from dataclasses import dataclass

from vulnforge.core.cve.correlator import correlate_transactions
from vulnforge.core.cve.nvd_client import CveMatch, NvdQueryError


@dataclass
class _Tx:
    id: int
    url: str
    method: str
    response_headers: dict


def test_correlates_a_vulnerable_banner_to_a_finding():
    calls = []

    def fake_query(product, version):
        calls.append((product, version))
        return [CveMatch(cve_id="CVE-2021-41773", description="Path traversal", severity="high", cvss_score=7.5, published="2021-10-05")]

    tx = _Tx(id=1, url="http://x.test/", method="GET", response_headers={"Server": "Apache/2.4.49"})
    results, errors = correlate_transactions([tx], query_fn=fake_query)

    assert errors == []
    assert 1 in results
    assert len(results[1]) == 1
    finding = results[1][0]
    assert finding.rule_id == "cve-correlation-cve-2021-41773"
    assert finding.severity == "high"
    assert finding.confidence == "potential"
    assert "CVE-2021-41773" in finding.evidence
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in finding.references
    assert calls == [("Apache", "2.4.49")]


def test_only_queries_each_unique_product_version_once(monkeypatch):
    calls = []

    def fake_query(product, version):
        calls.append((product, version))
        return []

    import vulnforge.core.cve.correlator as correlator_module
    monkeypatch.setattr(correlator_module.time, "sleep", lambda _s: None)

    tx1 = _Tx(id=1, url="http://x.test/a", method="GET", response_headers={"Server": "nginx/1.18.0"})
    tx2 = _Tx(id=2, url="http://x.test/b", method="GET", response_headers={"Server": "nginx/1.18.0"})
    results, errors = correlate_transactions([tx1, tx2], query_fn=fake_query)

    assert errors == []
    assert results == {}  # fake_query no devuelve matches
    assert calls == [("nginx", "1.18.0")]  # una sola consulta, aunque aparece en 2 transacciones


def test_a_failed_lookup_is_reported_but_does_not_stop_the_rest():
    def failing_query(product, version):
        raise NvdQueryError(f"fallo consultando {product} {version}")

    def ok_query(product, version):
        return [CveMatch(cve_id="CVE-9999-0001", description="", severity="medium", cvss_score=5.0, published="")]

    calls_order = []

    def mixed_query(product, version):
        calls_order.append(product)
        if product == "Apache":
            return failing_query(product, version)
        return ok_query(product, version)

    tx1 = _Tx(id=1, url="http://x.test/", method="GET", response_headers={"Server": "Apache/2.4.49"})
    tx2 = _Tx(id=2, url="http://x.test/other", method="GET", response_headers={"Server": "nginx/1.18.0"})
    results, errors = correlate_transactions([tx1, tx2], query_fn=mixed_query)

    assert len(errors) == 1
    assert "Apache" in errors[0]
    assert 1 not in results  # la consulta de Apache fallo, sin hallazgo
    assert 2 in results  # nginx si funciono, independiente del fallo anterior


def test_transactions_without_a_recognizable_banner_are_skipped():
    def never_called(product, version):
        raise AssertionError("no deberia llamarse si no hay senal de tecnologia")

    tx = _Tx(id=1, url="http://x.test/", method="GET", response_headers={"Content-Type": "text/html"})
    results, errors = correlate_transactions([tx], query_fn=never_called)
    assert results == {}
    assert errors == []
