"""Pruebas de core.chains.graph_layout: arma filas/nodos de un grafo de
cadenas de ataque sin tocar Qt (la parte que SI depende de Qt,
ui.widgets.attack_chain_graph, solo traduce esto a QGraphicsItem)."""
from __future__ import annotations

from vulnforge.core.chains.engine import AttackChain
from vulnforge.core.chains.graph_layout import build_chain_rows
from vulnforge.core.scanner.finding import Finding


def _finding(rule_id, title, severity):
    return Finding(
        rule_id=rule_id, title=title, category="c", severity=severity,
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    )


def _chain(findings, severity="critical", impact="Impacto de prueba.", confidence="potential"):
    return AttackChain(
        chain_id="test-chain", name="Cadena de prueba", host="x.test",
        severity=severity, impact=impact, findings=findings, confidence=confidence,
    )


def test_empty_chain_list_produces_no_rows():
    assert build_chain_rows([]) == []


def test_one_row_per_chain_with_a_node_per_step_plus_impact():
    chain = _chain([
        _finding("reflected-xss", "XSS", "high"),
        _finding("cookie-missing-httponly", "Cookie", "medium"),
    ])
    rows = build_chain_rows([chain])
    assert len(rows) == 1
    row = rows[0]
    assert "Cadena de prueba" in row.header
    assert "x.test" in row.header
    assert len(row.nodes) == 3  # 2 pasos + impacto


def test_step_nodes_carry_the_findings_own_severity_not_the_chains():
    chain = _chain([_finding("sqli-error-based", "SQLi", "critical")], severity="high")
    row = build_chain_rows([chain])[0]
    step_node, impact_node = row.nodes
    assert step_node.severity == "critical"
    assert step_node.is_impact is False
    assert impact_node.severity == "high"
    assert impact_node.is_impact is True


def test_step_node_subtitle_is_the_rule_id():
    chain = _chain([_finding("reflected-xss", "XSS", "high")])
    row = build_chain_rows([chain])[0]
    assert row.nodes[0].subtitle == "reflected-xss"


def test_impact_node_subtitle_is_the_chain_impact_text():
    chain = _chain([_finding("reflected-xss", "XSS", "high")], impact="Secuestro de sesion completo.")
    row = build_chain_rows([chain])[0]
    assert row.nodes[-1].title == "IMPACTO"
    assert row.nodes[-1].subtitle == "Secuestro de sesion completo."


def test_multiple_chains_produce_one_row_each_in_order():
    chain_a = _chain([_finding("reflected-xss", "XSS", "high")])
    chain_b = _chain([_finding("sqli-error-based", "SQLi", "critical")])
    rows = build_chain_rows([chain_a, chain_b])
    assert len(rows) == 2
    assert rows[0].nodes[0].title == "XSS"
    assert rows[1].nodes[0].title == "SQLi"


def test_row_header_and_field_carry_the_chain_confidence():
    # El grafo debe mostrar la confianza (eslabon mas debil), igual que
    # la lista de texto: una cadena critica POTENTIAL no se lee igual que
    # una CONFIRMED.
    row = build_chain_rows([_chain([_finding("reflected-xss", "XSS", "high")], confidence="potential")])[0]
    assert row.confidence == "potential"
    assert "potencial" in row.header

    row_conf = build_chain_rows([_chain([_finding("sqli-error-based", "SQLi", "high")], confidence="confirmed")])[0]
    assert row_conf.confidence == "confirmed"
    assert "CONFIRMADA" in row_conf.header


def test_cross_subdomain_row_shows_the_site_and_the_involved_hosts():
    # Una cadena de sitio (hosts distintos) debe mostrar el dominio
    # registrable, los subdominios involucrados, y el host en cada nodo.
    f1 = _finding("subdomain-takeover-candidate", "Takeover", "critical")
    f1.url = "http://assets.objetivo.test/"
    f2 = _finding("cookie-missing-httponly", "Cookie", "medium")
    f2.url = "http://app.objetivo.test/login"
    chain = AttackChain(
        chain_id="subdomain-takeover-to-session-theft", name="Takeover cross-subdominio",
        host="objetivo.test", severity="critical", impact="Robo de sesion.",
        findings=[f1, f2], confidence="high_confidence",
        hosts=["app.objetivo.test", "assets.objetivo.test"],
    )
    row = build_chain_rows([chain])[0]
    assert "sitio: objetivo.test" in row.header
    assert "assets.objetivo.test" in row.header and "app.objetivo.test" in row.header
    assert any("assets.objetivo.test" in n.subtitle for n in row.nodes)


def test_single_host_row_keeps_the_plain_host_header():
    row = build_chain_rows([_chain([_finding("reflected-xss", "XSS", "high")])])[0]
    assert "host: x.test" in row.header
    assert "sitio:" not in row.header


def test_severity_enum_like_objects_are_normalized_to_their_value():
    class _FakeSeverity:
        value = "critical"

    finding = _finding("reflected-xss", "XSS", "high")
    finding.severity = _FakeSeverity()
    row = build_chain_rows([_chain([finding])])[0]
    assert row.nodes[0].severity == "critical"
