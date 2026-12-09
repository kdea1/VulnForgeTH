"""Deteccion PASIVA de ASP.NET ViewState sin proteccion MAC
(`EnableViewStateMac="false"`, o un ViewState generado sin el campo
`__VIEWSTATEMAC` que lo acompana). Regla extremadamente valiosa y
barata: si un formulario trae `__VIEWSTATE` pero NO `__VIEWSTATEMAC`,
el servidor no esta firmando el ViewState, lo que permite a un
atacante que tambien conozca (o adivine via herramientas conocidas) la
clave de validacion fabricar un ViewState malicioso - con
`ysoserial.net` esto es una ruta directa y bien documentada a
ejecucion remota de codigo. Incluso sin la clave, la sola ausencia de
`__VIEWSTATEMAC` ya es una senal critica de configuracion insegura.

No envia ninguna solicitud nueva: analiza el HTML ya capturado,
reutilizando el mismo parser de formularios que usa el Crawler.
"""
from __future__ import annotations

from vulnforge.core.crawler.html_parser import parse_html
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding, PassiveExchange


def check_viewstate_mac_protection(exchange: PassiveExchange) -> list[Finding]:
    content_type = (exchange.response_headers or {}).get("Content-Type", "")
    if "html" not in content_type.lower():
        return []

    page = parse_html(exchange.response_body or "")
    findings: list[Finding] = []
    for form in page.forms:
        fields_lower = {f.lower() for f in form["fields"]}
        if "__viewstate" not in fields_lower:
            continue
        if "__viewstatemac" in fields_lower:
            continue  # protegido - nada que reportar

        action = form["action"] or "(la misma pagina)"
        findings.append(Finding(
            rule_id="aspnet-viewstate-without-mac",
            title="ASP.NET ViewState sin proteccion MAC (__VIEWSTATEMAC ausente)",
            category="aspnet-viewstate", severity=Severity.CRITICAL.value,
            confidence=ConfidenceLevel.CONFIRMED.value,
            url=exchange.url, method=exchange.method,
            evidence=(
                f"El formulario hacia {action!r} trae el campo __VIEWSTATE pero NO trae "
                "__VIEWSTATEMAC - el servidor no esta firmando el ViewState."
            ),
            description=(
                "Sin __VIEWSTATEMAC, el ViewState no esta protegido con un codigo de autenticacion "
                "de mensaje (MAC). Un atacante que conozca o recupere la clave de validacion (via "
                "configuracion expuesta, machineKey filtrada, o - en versiones vulnerables - tecnicas "
                "de oraculo de padding) puede fabricar un ViewState malicioso con herramientas como "
                "ysoserial.net, lo que tipicamente lleva a ejecucion remota de codigo completa en el "
                "servidor. Esta es la misma clase de configuracion insegura detras de CVEs reales "
                "conocidos en aplicaciones ASP.NET Webforms."
            ),
            recommendation=(
                "Habilitar EnableViewStateMac (es el valor por defecto desde .NET Framework 4.5.2 en "
                "adelante; versiones anteriores pueden tenerlo deshabilitado explicitamente en "
                "web.config). Nunca desactivarlo para 'solucionar' un error de validacion de "
                "ViewState - ese error casi siempre indica otro problema (una machineKey distinta "
                "entre nodos de un balanceador de carga, por ejemplo) que se soluciona de otra forma."
            ),
            transaction_id=exchange.transaction_id,
            references=["https://owasp.org/www-project-web-security-testing-guide/"],
        ))
    return findings
