"""Filtros de HTTP History y de Vulnerabilidades.

Logica pura (sin Qt) para poder probarla sola: la interfaz solo arma un
`TransactionFilter`/`FindingFilter` desde sus controles y le pregunta a
estas funciones que filas mostrar. Trabaja por duck-typing sobre las
filas del ORM (o cualquier objeto con los mismos atributos).

Busqueda de texto: sin distinguir mayusculas, y si se escriben varias
palabras tienen que aparecer TODAS (en cualquier orden y en cualquiera
de los campos), que es lo que se espera de un buscador.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

STATUS_CLASSES = ("2xx", "3xx", "4xx", "5xx", "error")


def enum_value(value) -> str:
    """Desenvuelve un enum (Severity/ConfidenceLevel/FindingStatus) a su
    `.value` plano, o deja un string tal cual (duck-typing: filas ORM y
    dataclasses en memoria guardan estos campos de formas distintas)."""
    return value.value if hasattr(value, "value") else (value or "")


_enum_value = enum_value  # alias interno, mismo nombre de siempre en este archivo


def _host_of(url: str) -> str:
    return (urlsplit(url or "").hostname or "").lower()


def _all_terms_present(text: str, haystack: str) -> bool:
    terms = text.lower().split()
    if not terms:
        return True
    haystack = haystack.lower()
    return all(term in haystack for term in terms)


def status_class(status_code: int | None, error: str = "") -> str:
    if error or not status_code:
        return "error"
    return f"{status_code // 100}xx"


@dataclass
class TransactionFilter:
    text: str = ""
    methods: set[str] = field(default_factory=set)  # vacio = todos
    status: str = ""  # "" = todos, o uno de STATUS_CLASSES
    host: str = ""
    source: str = ""  # proxy | repeater | crawler | manual | "" = todos
    include_bodies: bool = False

    def is_active(self) -> bool:
        return bool(self.text.strip() or self.methods or self.status or self.host.strip() or self.source)


def matches_transaction(tx, flt: TransactionFilter) -> bool:
    if flt.methods and (tx.method or "").upper() not in {m.upper() for m in flt.methods}:
        return False
    if flt.status and status_class(tx.status_code, tx.error or "") != flt.status:
        return False
    if flt.source and (tx.source or "") != flt.source:
        return False
    if flt.host.strip() and flt.host.strip().lower() not in _host_of(tx.url):
        return False
    haystack = f"{tx.method} {tx.url} {tx.status_code or ''} {tx.error or ''}"
    if flt.include_bodies:
        haystack += f" {tx.request_body or ''} {tx.response_body or ''}"
    return _all_terms_present(flt.text, haystack)


@dataclass
class FindingFilter:
    text: str = ""
    severities: set[str] = field(default_factory=set)  # vacio = todas
    status: str = ""  # "" = todos, "active" = sin descartados, o un FindingStatus.value
    engine: str = ""
    host: str = ""

    def is_active(self) -> bool:
        return bool(self.text.strip() or self.severities or self.status or self.engine or self.host.strip())


_DISCARDED = {"false_positive", "ignored", "resolved"}

# Estados que el sistema asigna solo: nunca son una decision final del
# analista (a diferencia de CONFIRMED_BY_ANALYST/FALSE_POSITIVE/IGNORED/
# RESOLVED, que el analista elige a proposito). Heuristicas de sugerencia
# automatica en bloque (ver core.triage.noise_suppression) usan esto para
# no sugerir de nuevo algo que ya se decidio, sin reimplementar su propio
# criterio de "sin revisar" por separado.
AUTO_ASSIGNED_STATUSES = {"new", "regressed", ""}


def matches_finding(finding, flt: FindingFilter) -> bool:
    if flt.severities and _enum_value(finding.severity) not in flt.severities:
        return False
    status = _enum_value(finding.status)
    if flt.status == "active":
        if status in _DISCARDED:
            return False
    elif flt.status and status != flt.status:
        return False
    if flt.engine and finding.engine != flt.engine:
        return False
    if flt.host.strip() and flt.host.strip().lower() not in _host_of(finding.url):
        return False
    haystack = " ".join(
        str(x) for x in (finding.title, finding.rule_id, finding.category, finding.url, finding.method,
                         finding.evidence, finding.analyst_notes or "")
    )
    return _all_terms_present(flt.text, haystack)
