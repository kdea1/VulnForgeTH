"""Crear un ticket (GitHub Issue o Jira Issue) a partir de un hallazgo.

Esto NO es una solicitud contra el objetivo de la auditoria - es una
llamada a la API del sistema de tickets del propio usuario (igual que la
correlacion CVE contra NVD), por eso no pasa por `ScopeManager`.

httpx recibe un `transport` opcional para poder probar la construccion
real de la solicitud (URL, headers, cuerpo) sin tocar la red - asi las
pruebas son deterministas y no dependen de una cuenta real de GitHub o
Jira. Verificar que esto funciona de punta a punta contra una cuenta real
le queda al usuario, con su propio token: esta herramienta nunca tiene
(ni deberia tener) credenciales de terceros para probarlo por su cuenta.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

GITHUB_API_URL = "https://api.github.com"
_TIMEOUT = 15.0


@dataclass
class TicketResult:
    url: str
    key: str  # numero de issue de GitHub, o clave de Jira (ej. "SEC-42")
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error


def _severity_label(severity: str) -> str:
    return {"critical": "CRITICA", "high": "ALTA", "medium": "MEDIA",
            "low": "BAJA", "informational": "INFORMATIVA"}.get(severity, severity.upper())


def build_markdown_body(finding) -> str:
    """Cuerpo en Markdown (GitHub lo renderiza nativamente; Jira Cloud
    tambien acepta Markdown en `renderedFields`, aunque la API de
    creacion exige el formato ADF - ver `_text_to_adf`)."""
    lines = [
        f"**Severidad:** {_severity_label(finding.severity)}  |  **Confianza:** {finding.confidence}",
        f"**Motor:** {finding.engine}  |  **Regla:** `{finding.rule_id}`",
        f"**URL:** `{finding.method} {finding.url}`",
        "",
        "### Evidencia",
        f"```\n{finding.evidence}\n```",
        "",
        "### Descripcion",
        finding.description or "(sin descripcion)",
        "",
        "### Recomendacion",
        finding.recommendation or "(sin recomendacion)",
        "",
        f"_Generado por VulnForgeTH - hallazgo #{finding.id}._",
    ]
    return "\n".join(lines)


def create_github_issue(repo: str, token: str, finding, *, transport: httpx.BaseTransport | None = None) -> TicketResult:
    """`repo` es "owner/nombre". `token` es un Personal Access Token con
    permiso `repo` (o `issues:write` si es un token fine-grained)."""
    url = f"{GITHUB_API_URL}/repos/{repo}/issues"
    payload = {
        "title": f"[{_severity_label(finding.severity)}] {finding.title}",
        "body": build_markdown_body(finding),
        "labels": ["security", f"severity:{finding.severity}"],
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        with httpx.Client(timeout=_TIMEOUT, transport=transport) as client:
            response = client.post(url, json=payload, headers=headers)
    except httpx.HTTPError as exc:
        return TicketResult(url="", key="", error=f"No se pudo contactar a GitHub: {exc}")

    if response.status_code >= 400:
        return TicketResult(url="", key="", error=_api_error_message("GitHub", response))
    data = response.json()
    return TicketResult(url=data.get("html_url", ""), key=str(data.get("number", "")))


def _text_to_adf(text: str) -> dict:
    """Convierte texto plano (parrafos separados por linea en blanco) al
    Atlassian Document Format minimo que exige la API de creacion de
    issues de Jira Cloud - no admite Markdown/texto plano directamente."""
    paragraphs = [p for p in text.split("\n\n") if p.strip()]
    content = []
    for paragraph in paragraphs:
        lines = paragraph.split("\n")
        children = []
        for i, line in enumerate(lines):
            if i > 0:
                children.append({"type": "hardBreak"})
            if line:
                children.append({"type": "text", "text": line})
        content.append({"type": "paragraph", "content": children or [{"type": "text", "text": " "}]})
    return {"type": "doc", "version": 1, "content": content}


def build_jira_description(finding) -> dict:
    plain = (
        f"Severidad: {_severity_label(finding.severity)} | Confianza: {finding.confidence}\n"
        f"Motor: {finding.engine} | Regla: {finding.rule_id}\n"
        f"URL: {finding.method} {finding.url}\n\n"
        f"Evidencia:\n{finding.evidence}\n\n"
        f"Descripcion:\n{finding.description or '(sin descripcion)'}\n\n"
        f"Recomendacion:\n{finding.recommendation or '(sin recomendacion)'}\n\n"
        f"Generado por VulnForgeTH - hallazgo #{finding.id}."
    )
    return _text_to_adf(plain)


def create_jira_issue(
    base_url: str, email: str, api_token: str, project_key: str, finding,
    issue_type: str = "Bug", *, transport: httpx.BaseTransport | None = None,
) -> TicketResult:
    """`base_url` es el dominio de tu sitio Jira Cloud, ej.
    'https://tuempresa.atlassian.net'. Se autentica con email + API token
    (Basic Auth, el metodo que exige la API de Jira Cloud - NUNCA la
    contrasena real de la cuenta)."""
    url = f"{base_url.rstrip('/')}/rest/api/3/issue"
    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": f"[{_severity_label(finding.severity)}] {finding.title}",
            "description": build_jira_description(finding),
            "issuetype": {"name": issue_type},
            "labels": ["security", f"severity-{finding.severity}"],
        }
    }
    try:
        with httpx.Client(timeout=_TIMEOUT, transport=transport) as client:
            response = client.post(url, json=payload, auth=(email, api_token))
    except httpx.HTTPError as exc:
        return TicketResult(url="", key="", error=f"No se pudo contactar a Jira: {exc}")

    if response.status_code >= 400:
        return TicketResult(url="", key="", error=_api_error_message("Jira", response))
    data = response.json()
    key = data.get("key", "")
    return TicketResult(url=f"{base_url.rstrip('/')}/browse/{key}" if key else "", key=key)


def _api_error_message(service: str, response: httpx.Response) -> str:
    try:
        body = response.json()
        detail = body.get("message") or body.get("errorMessages") or body.get("errors") or body
    except ValueError:
        detail = response.text[:300]
    return f"{service} respondio {response.status_code}: {detail}"
