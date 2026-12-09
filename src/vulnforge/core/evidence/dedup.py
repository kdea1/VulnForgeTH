"""Agrupacion de hallazgos duplicados (seccion 13: "Agrupar hallazgos
duplicados... Identificar hallazgos que afectan a multiples rutas").

Logica pura: agrupa por regla (`rule_id`), ya que la misma regla
disparando en muchas URLs suele ser el mismo problema de fondo (ej. "falta
Content-Security-Policy" en 40 paginas distintas de la misma aplicacion)
y mostrarlo como 40 filas identicas en la UI no ayuda al analista.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit


def normalize_url_for_grouping(url: str) -> str:
    """Quita la query string (los parametros concretos no cambian de que
    se trata el hallazgo) para que /users/1 y /users/2 con el mismo
    problema cuenten como la misma ruta afectada.
    """
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


@dataclass
class FindingGroup:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    count: int
    affected_urls: list[str] = field(default_factory=list)
    finding_ids: list[int] = field(default_factory=list)


def group_findings(findings) -> list[FindingGroup]:
    """`findings` es cualquier iterable de objetos con los atributos de
    `Finding` (filas ORM o dataclasses). Devuelve los grupos ordenados
    por cantidad de ocurrencias, de mayor a menor (lo mas repetido
    primero, suele ser lo mas rentable de corregir globalmente).
    """
    groups: dict[str, FindingGroup] = {}

    for finding in findings:
        key = finding.rule_id
        normalized_url = normalize_url_for_grouping(finding.url or "")

        if key not in groups:
            severity = finding.severity.value if hasattr(finding.severity, "value") else finding.severity
            confidence = finding.confidence.value if hasattr(finding.confidence, "value") else finding.confidence
            groups[key] = FindingGroup(
                rule_id=finding.rule_id, title=finding.title, category=finding.category,
                severity=severity, confidence=confidence, count=0,
            )

        group = groups[key]
        group.count += 1
        group.finding_ids.append(finding.id)
        if normalized_url and normalized_url not in group.affected_urls:
            group.affected_urls.append(normalized_url)

    return sorted(groups.values(), key=lambda g: g.count, reverse=True)
