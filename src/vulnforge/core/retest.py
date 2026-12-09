"""Reverificar un hallazgo: reenvia la solicitud que lo origino y vuelve
a correr el motor que lo detecto, para ver si sigue presente despues de
una supuesta correccion.

Honesto por diseno:
  - Solo reverifica lo que se puede reenviar: hallazgos pasivos y activos
    que tienen una transaccion de origen. Para los demas (TLS, DNS,
    GraphQL, comparacion de permisos, CVE por banner, secretos en JS)
    devuelve NOT_RETESTABLE con el motivo, en vez de fingir un resultado.
  - "Ya no aparece" no es prueba absoluta de que este corregido (pudo ser
    una respuesta distinta por azar, o la correccion esconde el sintoma
    sin arreglar la causa). El estado que pone, RESOLVED, es reversible y
    la nota lo deja claro.
  - Reenviar una solicitud activa vuelve a mandar payloads de prueba
    (no destructivos), igual que el escaneo activo original.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from vulnforge.core.models import HttpTransaction
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.passive.engine import run_passive_rules

PRESENT = "present"
GONE = "gone"
NOT_RETESTABLE = "not_retestable"

_RETESTABLE_ENGINES = {"passive", "active"}


@dataclass
class RetestResult:
    outcome: str  # PRESENT | GONE | NOT_RETESTABLE
    detail: str


def _resend(scope_manager, method: str, url: str, headers: dict, body: str, timeout: float) -> httpx.Response | None:
    if not scope_manager.check(url).allowed:
        return None
    try:
        content = body.encode("utf-8") if isinstance(body, str) else body
        with httpx.Client(verify=True, follow_redirects=False, timeout=timeout) as client:
            return client.request(method, url, headers=headers or None, content=content or None)
    except httpx.HTTPError:
        return None


def retest_finding(project, finding, timeout: float = 15.0) -> RetestResult:
    """`finding` es un FindingRow ya cargado (tiene rule_id, engine,
    transaction_id)."""
    engine = finding.engine
    if engine not in _RETESTABLE_ENGINES:
        return RetestResult(
            NOT_RETESTABLE,
            f"El motor '{engine}' no se puede reverificar reenviando una solicitud "
            "(ej. TLS, DNS, GraphQL, CVE por banner, comparacion de permisos). "
            "Volve a correr ese analisis manualmente.",
        )
    if finding.transaction_id is None:
        return RetestResult(NOT_RETESTABLE, "El hallazgo no tiene una solicitud de origen guardada.")

    with project.db.session() as session:
        tx = session.get(HttpTransaction, finding.transaction_id)
        if tx is None or tx.project_id != project.project_id:
            return RetestResult(NOT_RETESTABLE, "Ya no existe la solicitud de origen en el historial.")
        method, url = tx.method, tx.url
        request_headers = dict(tx.request_headers or {})
        request_body = tx.request_body or ""

    scope = project.scope_manager()
    rule_id = finding.rule_id

    if engine == "active":
        active_engine = ActiveScanEngine(scope, ActiveScanConfig())
        fresh = active_engine.scan_exchange(
            transaction_id=finding.transaction_id, method=method, url=url,
            request_headers=request_headers, request_body=request_body,
            baseline_status=None, baseline_response_body="",
        )
        still = any(f.rule_id == rule_id for f in fresh)
    else:  # passive: reenviar la solicitud y correr las reglas pasivas sobre la respuesta FRESCA
        response = _resend(scope, method, url, request_headers, request_body, timeout)
        if response is None:
            return RetestResult(
                NOT_RETESTABLE,
                "No se pudo reenviar la solicitud (fuera de alcance, error de red o host caido).",
            )
        exchange = PassiveExchange(
            transaction_id=finding.transaction_id, method=method, url=url,
            request_headers=request_headers, response_headers=dict(response.headers),
            response_body=response.text, status_code=response.status_code,
            request_body=request_body,
        )
        still = any(f.rule_id == rule_id for f in run_passive_rules(exchange))

    if still:
        return RetestResult(PRESENT, "El hallazgo SIGUE presente al reenviar su solicitud.")
    return RetestResult(GONE, "El hallazgo ya NO aparece al reenviar su solicitud (probable correccion).")
