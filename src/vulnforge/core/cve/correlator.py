"""Correlaciona las tecnologias detectadas en el HTTP History de un
proyecto (ver `signatures.py`) con vulnerabilidades conocidas en el NVD
publico (ver `nvd_client.py`), y devuelve un `Finding` por cada CVE
encontrado, agrupado por la transaccion donde se vio el banner.

Nota de honestidad (igual que otras reglas heuristicas del proyecto):
la presencia de un banner "Apache/2.4.49" no prueba que el CVE aplique
de verdad en este servidor (pudo parchearse sin cambiar el numero de
version publicado, o el banner puede estar falseado a proposito) - por
eso la confianza siempre es POTENTIAL, nunca CONFIRMED, y la
descripcion de cada hallazgo lo deja explicito.

Se consulta NVD una sola vez por cada (producto, version) UNICO
detectado en todo el historial (cache en memoria durante la llamada),
con una pequena pausa entre consultas distintas para no superar el
limite de tasa publico de NVD (5 solicitudes / 30s sin clave de API) -
pero el hallazgo resultante se adjunta a CADA transaccion donde se vio
ese banner, para que el panel de Vulnerabilidades pueda seguir
reemplazando los hallazgos de este motor transaccion por transaccion,
igual que los demas motores (pasivo/API/JS/activo).
"""
from __future__ import annotations

import time
from typing import Callable, Protocol

from vulnforge.core.cve.nvd_client import CveMatch, NvdQueryError, query_cves_for_product
from vulnforge.core.cve.signatures import TechSignal, extract_tech_signals
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding

_DELAY_BETWEEN_LOOKUPS_SECONDS = 2.0

QueryFn = Callable[[str, str], list[CveMatch]]


class _TransactionLike(Protocol):
    id: int
    url: str
    method: str
    response_headers: dict


def _severity_value(raw: str) -> str:
    try:
        return Severity(raw).value
    except ValueError:
        return Severity.MEDIUM.value


def _build_finding(signal: TechSignal, match: CveMatch, tx: _TransactionLike) -> Finding:
    score_text = f"{match.cvss_score}" if match.cvss_score is not None else "N/D"
    return Finding(
        rule_id=f"cve-correlation-{match.cve_id.lower()}",
        title=f"{match.cve_id}: posible componente vulnerable ({signal.product} {signal.version})",
        category="known-vulnerable-component",
        severity=_severity_value(match.severity),
        confidence=ConfidenceLevel.POTENTIAL.value,
        url=tx.url,
        method=tx.method,
        evidence=(
            f"Encabezado {signal.header_name}: {signal.raw_header!r} anuncia "
            f"{signal.product} {signal.version}, que coincide con {match.cve_id} "
            f"(CVSS {score_text}). {match.description[:300]}"
        ),
        description=(
            "El banner HTTP anuncia esta version del componente, que coincide con un CVE "
            "conocido en la base publica del NVD. Esto NO confirma que el objetivo sea "
            "explotable: el banner puede estar desactualizado respecto a parches reales ya "
            "aplicados, o ser falso a proposito. Verificar manualmente antes de reportarlo "
            "como confirmado."
        ),
        recommendation=(
            f"Actualizar {signal.product} a una version sin el CVE reportado, o confirmar "
            "que ya esta parcheado aunque el banner no lo refleje; considerar ademas "
            "suprimir/genericizar la version en el banner."
        ),
        transaction_id=getattr(tx, "id", None),
        references=[f"https://nvd.nist.gov/vuln/detail/{match.cve_id}"],
        engine="cve_correlation",
    )


def correlate_transactions(
    transactions: list, query_fn: QueryFn = query_cves_for_product
) -> tuple[dict[int, list[Finding]], list[str]]:
    """Devuelve ({transaction_id: [Finding, ...]}, errores_de_consulta).

    `query_fn` es inyectable (recibe producto, version) para que las
    pruebas unitarias de la logica de agrupado/dedup no dependan de la
    red real; por defecto usa el cliente real de NVD.
    """
    cache: dict[tuple[str, str], list[CveMatch] | None] = {}
    errors: list[str] = []
    results: dict[int, list[Finding]] = {}
    is_first_lookup = True

    for tx in transactions:
        signals = extract_tech_signals(getattr(tx, "response_headers", None) or {})
        if not signals:
            continue

        tx_findings: list[Finding] = []
        for signal in signals:
            key = (signal.product.lower(), signal.version)
            if key not in cache:
                if not is_first_lookup:
                    time.sleep(_DELAY_BETWEEN_LOOKUPS_SECONDS)
                is_first_lookup = False
                try:
                    cache[key] = query_fn(signal.product, signal.version)
                except NvdQueryError as exc:
                    cache[key] = None
                    errors.append(str(exc))

            matches = cache[key]
            if not matches:
                continue
            tx_findings.extend(_build_finding(signal, match, tx) for match in matches)

        if tx_findings:
            results[tx.id] = tx_findings

    return results, errors
