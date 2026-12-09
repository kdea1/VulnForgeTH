"""Motor de analisis pasivo: ejecuta todas las reglas habilitadas sobre
una transaccion ya registrada. No envia ninguna solicitud de red.
"""
from __future__ import annotations

from vulnforge.core.scanner.finding import Finding, PassiveExchange
from vulnforge.core.scanner.passive.rules import ALL_RULES


def run_passive_rules(exchange: PassiveExchange) -> list[Finding]:
    findings: list[Finding] = []
    for rule in ALL_RULES:
        try:
            findings.extend(rule(exchange))
        except Exception:  # pragma: no cover - una regla rota no debe tumbar el escaneo
            continue
    return findings
