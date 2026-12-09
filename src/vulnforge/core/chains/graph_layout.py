"""Convierte una lista de `AttackChain` (ver core.chains.engine) en una
estructura de datos simple -filas de nodos y flechas- lista para que
la UI la dibuje como un grafo. Logica pura (sin Qt), para poder
probarla sin arrancar una QApplication: la parte que SI depende de Qt
(ui.widgets.attack_chain_graph) solo traduce esto a QGraphicsItem.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from vulnforge.core.chains.engine import _host_of


@dataclass(frozen=True)
class GraphNode:
    title: str
    subtitle: str
    severity: str
    is_impact: bool = False


@dataclass(frozen=True)
class GraphRow:
    header: str
    severity: str
    confidence: str = "potential"
    nodes: list[GraphNode] = field(default_factory=list)


# La confianza de una cadena es la de su eslabon mas debil (ver
# core.chains.engine). La lista de texto ya la mostraba; el grafo tambien
# debe, para que una cadena critica armada con dos heuristicas POTENTIAL
# no se lea igual que una de dos hallazgos CONFIRMED.
_CONFIDENCE_LABEL = {
    "confirmed": "CONFIRMADA",
    "high_confidence": "confianza alta",
    "potential": "potencial",
    "informative": "informativa",
}


def build_chain_rows(chains: list) -> list[GraphRow]:
    rows: list[GraphRow] = []
    for chain in chains:
        hosts = getattr(chain, "hosts", None) or []
        cross_subdomain = len(hosts) > 1
        nodes = []
        for f in chain.findings:
            # En una cadena cross-subdominio cada pieza puede estar en un
            # subdominio distinto; se muestra el host en el subtitulo para
            # que quede claro de donde viene cada eslabon.
            subtitle = f"{f.rule_id}  @ {_host_of(getattr(f, 'url', ''))}" if cross_subdomain else f.rule_id
            nodes.append(GraphNode(title=f.title, subtitle=subtitle, severity=_severity_value(f.severity)))
        nodes.append(GraphNode(title="IMPACTO", subtitle=chain.impact, severity=chain.severity, is_impact=True))
        confidence = getattr(chain, "confidence", "") or "potential"
        label = _CONFIDENCE_LABEL.get(confidence, confidence)
        if cross_subdomain:
            scope_text = f"sitio: {chain.host}  -  entre: {', '.join(hosts)}"
        else:
            scope_text = f"host: {chain.host}"
        rows.append(GraphRow(
            header=f"{chain.name}  ({scope_text}  -  evidencia: {label})",
            severity=chain.severity, confidence=confidence, nodes=nodes,
        ))
    return rows


def _severity_value(severity) -> str:
    return severity.value if hasattr(severity, "value") else severity
