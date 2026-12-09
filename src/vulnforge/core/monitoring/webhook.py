"""Notificaciones del modo monitoreo continuo (`vulnforge.cli monitor`):
cuando aparecen hallazgos NUEVOS respecto a la corrida anterior, se
puede avisar por un webhook (una sola solicitud POST con JSON), en el
formato generico o en el que esperan los "incoming webhooks" de Slack/
Discord - sin necesitar ninguna libreria de esos proveedores.

Esto es una llamada a un servicio de notificacion que el propio
usuario configuro (igual que core.integrations.tickets o
core.auth.oauth_flow), no una solicitud contra el objetivo auditado -
por eso no pasa por ScopeManager.
"""
from __future__ import annotations

import httpx

_MAX_TITLES_SHOWN = 10


def _build_payload(webhook_format: str, project_name: str, diff_summary: dict, new_titles: list[str]) -> dict:
    lines = [f"[{project_name}] {len(new_titles)} hallazgo(s) nuevo(s) en el ultimo escaneo:"]
    lines += [f"- {t}" for t in new_titles[:_MAX_TITLES_SHOWN]]
    if len(new_titles) > _MAX_TITLES_SHOWN:
        lines.append(f"... y {len(new_titles) - _MAX_TITLES_SHOWN} mas.")
    text = "\n".join(lines)

    if webhook_format == "slack":
        return {"text": text}
    if webhook_format == "discord":
        return {"content": text}
    return {"project": project_name, "summary": diff_summary, "new_finding_titles": new_titles}


def send_webhook_notification(
    url: str,
    project_name: str,
    diff_summary: dict,
    new_titles: list[str],
    webhook_format: str = "generic",
    timeout: float = 10.0,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, str]:
    """Devuelve (ok, error). Nunca lanza una excepcion: un webhook caido
    no debe tumbar la corrida de monitoreo, solo reportarse."""
    payload = _build_payload(webhook_format, project_name, diff_summary, new_titles)
    try:
        with httpx.Client(timeout=timeout, transport=transport) as client:
            response = client.post(url, json=payload)
    except httpx.HTTPError as exc:
        return False, f"No se pudo contactar el webhook: {exc}"
    if response.status_code >= 400:
        return False, f"El webhook respondio {response.status_code}: {response.text[:300]}"
    return True, ""
