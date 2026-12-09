"""Motor de cadenas de ataque: no envia ninguna solicitud nueva ni
repite ningun escaneo - combina hallazgos YA GUARDADOS (de cualquier
motor: pasivo, activo, CVE, etc.) que, juntos en el MISMO HOST, forman
un impacto mayor al que cualquiera tendria aislado. Ningun escaner
"profesional" (Burp/ZAP/Caido) conecta esto automaticamente por su
cuenta: dejan notar la combinacion al analista humano. Aqui se vuelve
un paso explicito del flujo.

Cada patron de cadena es DECLARATIVO (ver `patterns.py`): una lista
ORDENADA de pasos, cada paso una funcion que decide si un hallazgo
cumple ese rol en la cadena (por rule_id, severidad, etc.). Si TODOS
los pasos de un patron coinciden con al menos un hallazgo del MISMO
HOST, se genera una `AttackChain` con los hallazgos involucrados y una
explicacion del impacto combinado.

Honestidad: una cadena detectada es una HIPOTESIS razonable basada en
que las piezas existen en el mismo host, no una prueba de explotacion
end-to-end (eso exigiria encadenar solicitudes reales, fuera de
alcance de esta entrega). Cada patron deja explicito en su `impact`
que hace falta confirmar manualmente antes de reportarlo como cierto.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

FindingMatcher = Callable[[object], bool]


@dataclass(frozen=True)
class ChainStep:
    label: str
    matches: FindingMatcher


@dataclass(frozen=True)
class ChainPattern:
    chain_id: str
    name: str
    severity: str
    impact: str
    steps: list[ChainStep]
    # "host": los pasos deben coincidir en el MISMO host exacto (default,
    # el comportamiento clasico). "site": basta con que caigan en el mismo
    # DOMINIO REGISTRABLE (eTLD+1), o sea entre subdominios hermanos
    # (app.x.com + assets.x.com). Un camino real cruza subdominios cuando
    # una cookie o un CORS estan alcanzados al dominio padre, algo que el
    # agrupado por host exacto nunca podia ver.
    scope: str = "host"
    # Solo para scope="site": exigir que los pasos esten en al menos DOS
    # hosts distintos. Asi un patron cross-subdominio no se dispara cuando
    # todas las piezas estan en el mismo host (ese caso ya lo cubre un
    # patron de scope="host").
    cross_host_only: bool = False


@dataclass
class AttackChain:
    chain_id: str
    name: str
    host: str  # host exacto (scope host) o dominio registrable (scope site)
    severity: str
    impact: str
    findings: list  # uno por paso de la cadena, en el mismo orden que ChainPattern.steps
    confidence: str = "potential"  # la del eslabon MAS DEBIL (ver _weakest_confidence)
    hosts: list = field(default_factory=list)  # hosts distintos de los hallazgos (p/ cadenas cross-subdominio)


# De menos a mas solido. Una cadena vale tanto como su eslabon mas debil:
# si uno de los hallazgos es solo una heuristica POTENTIAL, toda la cadena
# es como mucho POTENTIAL por mas critico que sea el impacto si se
# confirmara. Asi el analista distingue una cadena de dos hallazgos
# CONFIRMED (muy probable) de una armada con dos heuristicas sueltas.
_CONFIDENCE_ORDER = ("informative", "potential", "high_confidence", "confirmed")


def _confidence_value(finding) -> str:
    raw = getattr(finding, "confidence", "")
    raw = raw.value if hasattr(raw, "value") else (raw or "")
    return raw if raw in _CONFIDENCE_ORDER else "potential"


def _weakest_confidence(findings: list) -> str:
    if not findings:
        return "potential"
    return min(
        (_confidence_value(f) for f in findings),
        key=lambda c: _CONFIDENCE_ORDER.index(c),
    )


def _host_of(url: str) -> str:
    return (urlsplit(url or "").hostname or "").lower()


# Sufijos publicos de varias etiquetas mas comunes: sin la lista completa
# (PSL), "a.co.uk" se tomaria como dominio "co.uk" y agruparia dominios no
# relacionados. Con esta tabla, el dominio registrable de "x.co.uk" es
# "x.co.uk" (eTLD+1 = 3 etiquetas) y no "co.uk". Es una heuristica acotada
# a los casos frecuentes, no la PSL entera - se documenta como tal.
_MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "or.jp", "ne.jp", "go.jp",
    "com.br", "com.ar", "com.mx", "com.co", "com.tr", "com.cn",
    "co.in", "co.nz", "co.za", "co.kr",
    "com.sg", "com.hk", "com.tw", "com.sa", "com.ua",
})


def _registrable_domain(host: str) -> str:
    """Dominio registrable (eTLD+1) de un host: 'app.x.com' -> 'x.com',
    'api.x.co.uk' -> 'x.co.uk'. Dos subdominios hermanos comparten este
    valor; por eso sirve para agrupar una cadena cross-subdominio. Para un
    host sin punto (o una IP) devuelve el host tal cual."""
    host = (host or "").lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _select_matches(steps: list[ChainStep], candidates: list, cross_host_only: bool) -> list | None:
    """Elige un hallazgo por paso (el primero que coincide), pero si
    cross_host_only es True prefiere, para cada paso, un hallazgo en un
    host todavia no usado - asi la cadena abarca subdominios distintos
    cuando es posible. Devuelve None si algun paso no tiene match, o si
    cross_host_only pero no se logra abarcar >=2 hosts."""
    picked: list = []
    used_hosts: set[str] = set()
    for step in steps:
        matches = [f for f in candidates if step.matches(f)]
        if not matches:
            return None
        chosen = matches[0]
        if cross_host_only:
            fresh = next((f for f in matches if _host_of(getattr(f, "url", "")) not in used_hosts), None)
            if fresh is not None:
                chosen = fresh
        picked.append(chosen)
        used_hosts.add(_host_of(getattr(chosen, "url", "")))
    if cross_host_only and len(used_hosts) < 2:
        return None
    return picked


def find_attack_chains(findings: list, patterns: list[ChainPattern]) -> list[AttackChain]:
    """Agrupa `findings` por host (scope "host") y por dominio registrable
    (scope "site"), y para cada grupo comprueba cada patron de su scope:
    si todos sus pasos tienen al menos un hallazgo que coincide EN ESE
    GRUPO, se reporta una cadena. Un mismo grupo puede disparar varios
    patrones; un mismo patron no se repite para el mismo grupo (se toma el
    primer hallazgo que coincide con cada paso, prefiriendo hosts
    distintos cuando el patron es cross-subdominio).
    """
    by_host: dict[str, list] = {}
    by_site: dict[str, list] = {}
    for finding in findings:
        host = _host_of(getattr(finding, "url", ""))
        if not host:
            continue
        by_host.setdefault(host, []).append(finding)
        by_site.setdefault(_registrable_domain(host), []).append(finding)

    chains: list[AttackChain] = []
    for pattern in patterns:
        groups = by_site if pattern.scope == "site" else by_host
        for group_key, group_findings in groups.items():
            matched_findings = _select_matches(pattern.steps, group_findings, pattern.cross_host_only)
            if matched_findings is None:
                continue
            hosts = sorted({_host_of(getattr(f, "url", "")) for f in matched_findings})
            chains.append(
                AttackChain(
                    chain_id=pattern.chain_id,
                    name=pattern.name,
                    host=group_key,
                    severity=pattern.severity,
                    impact=pattern.impact,
                    findings=matched_findings,
                    confidence=_weakest_confidence(matched_findings),
                    hosts=hosts,
                )
            )
    return chains
