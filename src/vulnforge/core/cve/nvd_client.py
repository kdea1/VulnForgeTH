"""Cliente minimo para la API publica del NVD (NIST), usado SOLO para
correlacionar un producto+version ya detectado (ver `signatures.py`)
con vulnerabilidades conocidas.

Dos aclaraciones de diseno importantes:

  - Privacidad: esto NUNCA envia el host/URL del objetivo de la
    auditoria a NVD, solo el nombre y version del producto detectado
    (informacion que ya es publica: viene del propio banner HTTP que el
    servidor manda a cualquiera). El objetivo en si nunca se menciona.

  - Alcance: esto NO es una solicitud contra el objetivo de la
    auditoria - es una consulta a una base de datos publica de
    vulnerabilidades conocidas (igual que buscar en una wordlist o en
    una tabla de CVEs offline), por eso deliberadamente no pasa por
    `ScopeManager`: no hay ningun host del proyecto al que "alcance" se
    le pueda aplicar aqui.

Un fallo de red (NVD caido, timeout, limite de tasa sin clave de API)
NUNCA debe tumbar un escaneo completo: se expone como `NvdQueryError`
para que el llamador (`correlator.py`) lo capture por cada consulta
individual y siga con las demas.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_RESULTS = 5

# NVD esta detras de Cloudflare, que bloquea el User-Agent generico que
# httpx manda por defecto ("python-httpx/x.x") como si fuera un bot -
# aunque la API en si no lo exige, hace falta uno que parezca de
# navegador para que la respuesta llegue (comprobado contra el servicio
# real; sin esto, NVD devuelve 503 de Cloudflare siempre, nunca datos).
_REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    )
}

_SEVERITY_MAP = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


@dataclass
class CveMatch:
    cve_id: str
    description: str
    severity: str  # critical|high|medium|low - ya mapeado al Severity de VulnForge
    cvss_score: float | None
    published: str


class NvdQueryError(Exception):
    """La consulta a NVD fallo (red, timeout, respuesta invalida)."""


def _map_severity(cvss_severity: str | None) -> str:
    return _SEVERITY_MAP.get((cvss_severity or "").upper(), "medium")


def _extract_cvss(metrics: dict) -> tuple[str | None, float | None]:
    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(metric_key)
        if metric_list:
            entry = metric_list[0]
            cvss_data = entry.get("cvssData", {})
            score = cvss_data.get("baseScore")
            severity = entry.get("baseSeverity") or cvss_data.get("baseSeverity")
            return severity, score
    return None, None


def query_cves_for_product(
    product: str,
    version: str,
    max_results: int = DEFAULT_MAX_RESULTS,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[CveMatch]:
    params = {"keywordSearch": f"{product} {version}", "resultsPerPage": str(max_results)}
    try:
        response = httpx.get(NVD_API_URL, params=params, timeout=timeout, headers=_REQUEST_HEADERS)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise NvdQueryError(f"No se pudo consultar NVD para {product} {version}: {exc}") from exc

    matches: list[CveMatch] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        description = next(
            (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
        )
        severity_raw, score = _extract_cvss(cve.get("metrics", {}))
        matches.append(
            CveMatch(
                cve_id=cve_id,
                description=description,
                severity=_map_severity(severity_raw),
                cvss_score=score,
                published=cve.get("published", ""),
            )
        )
    return matches
