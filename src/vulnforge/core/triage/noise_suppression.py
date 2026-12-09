"""Deteccion de "ruido plantillado": grupos grandes de hallazgos con el
mismo `rule_id` y la MISMA evidencia textual, repetida en muchas URLs
distintas.

Esto NO prueba que sean falsos positivos - esa decision sigue siendo
siempre del analista, marcando el estado del hallazgo (ver seccion 13,
Centro de Evidencias). Es una heuristica de bulk triage: si 30
hallazgos POTENTIAL tienen exactamente la misma evidencia (por ejemplo,
la misma cabecera ausente, con el mismo texto de regla, en 30 paginas
distintas de la misma app), suele ser mas productivo para el analista
revisarlos y descartarlos juntos de una vez que fila por fila.

Deliberadamente excluye:
- Hallazgos CONFIRMED o HIGH_CONFIDENCE: un hallazgo ya confirmado no se
  sugiere como ruido sin importar cuantas veces se repita.
- Hallazgos que el analista ya reviso (cualquier estado que no sea
  NEW o REGRESSED, ver `core.filters.AUTO_ASSIGNED_STATUSES`): no hace
  falta sugerir de nuevo algo que ya se decidio. REGRESSED cuenta como
  "sin revisar" igual que NEW - el sistema lo asigna solo, el analista
  nunca lo elige a proposito, y el filtro "Vigentes" de Vulnerabilidades
  ya lo trata como activo.
- Evidencia vacia: no hay texto para agrupar.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from vulnforge.core.filters import AUTO_ASSIGNED_STATUSES, enum_value as _value

_SUGGESTIBLE_CONFIDENCE = {"potential", "informative"}


@dataclass
class NoiseSuspectGroup:
    rule_id: str
    evidence: str
    count: int
    finding_ids: list[int] = field(default_factory=list)
    affected_urls: list[str] = field(default_factory=list)


def detect_templated_noise(findings, min_occurrences: int = 5) -> list[NoiseSuspectGroup]:
    """`findings` es cualquier iterable de objetos con los atributos de
    `Finding` (filas ORM o dataclasses). Devuelve los grupos con al
    menos `min_occurrences` hallazgos NEW/POTENTIAL (o INFORMATIVE) que
    comparten exactamente el mismo `rule_id` + evidencia, ordenados por
    cantidad de ocurrencias (lo mas repetido primero).
    """
    groups: dict[tuple[str, str], NoiseSuspectGroup] = {}

    for finding in findings:
        if _value(finding.confidence) not in _SUGGESTIBLE_CONFIDENCE:
            continue
        if _value(finding.status) not in AUTO_ASSIGNED_STATUSES:
            continue
        evidence = (finding.evidence or "").strip()
        if not evidence:
            continue

        key = (finding.rule_id, evidence)
        group = groups.get(key)
        if group is None:
            group = groups[key] = NoiseSuspectGroup(rule_id=finding.rule_id, evidence=evidence, count=0)
        group.count += 1
        group.finding_ids.append(finding.id)
        if finding.url and finding.url not in group.affected_urls:
            group.affected_urls.append(finding.url)

    return sorted(
        (g for g in groups.values() if g.count >= min_occurrences),
        key=lambda g: g.count,
        reverse=True,
    )
