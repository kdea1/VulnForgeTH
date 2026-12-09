"""Deteccion PASIVA de formularios POST sin un campo con pinta de
token anti-CSRF (csrf/token/authenticity/nonce/xsrf). No envia
ninguna solicitud nueva: analiza el HTML ya capturado.

Heuristica, no una confirmacion: un formulario puede estar protegido
por un mecanismo que no se ve en el HTML estatico (un header
personalizado agregado por JavaScript, el patron de "doble cookie" con
SameSite, un token inyectado dinamicamente despues de cargar la
pagina). Por eso el hallazgo queda siempre en confianza POTENTIAL -
senala "no se ve proteccion en este HTML", nunca "no hay proteccion".
"""
from __future__ import annotations

from vulnforge.core.crawler.html_parser import parse_html
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding, PassiveExchange

_TOKEN_NAME_MARKERS = ("csrf", "token", "authenticity", "nonce", "xsrf")


def _looks_like_csrf_token_field(field_name: str) -> bool:
    lowered = field_name.lower()
    return any(marker in lowered for marker in _TOKEN_NAME_MARKERS)


def check_csrf_protection(exchange: PassiveExchange) -> list[Finding]:
    content_type = (exchange.response_headers or {}).get("Content-Type", "")
    if "html" not in content_type.lower():
        return []

    page = parse_html(exchange.response_body or "")
    findings: list[Finding] = []
    for form in page.forms:
        if form["method"] != "POST":
            continue
        if any(_looks_like_csrf_token_field(f) for f in form["fields"]):
            continue
        action = form["action"] or "(la misma pagina)"
        findings.append(Finding(
            rule_id="csrf-missing-token",
            title=f"Formulario POST sin token anti-CSRF visible (destino: {action})",
            category="csrf", severity=Severity.MEDIUM.value, confidence=ConfidenceLevel.POTENTIAL.value,
            url=exchange.url, method=exchange.method,
            evidence=(
                f"Formulario POST hacia {action!r} con campos {form['fields']} - ninguno tiene nombre "
                "con pinta de token anti-CSRF."
            ),
            description=(
                "No se encontro, en el HTML de esta pagina, un campo oculto con nombre tipo csrf/"
                "token/authenticity/nonce en este formulario POST. Esto NO confirma que falte "
                "proteccion real: podria estar validada via un header personalizado agregado por "
                "JavaScript, o el patron de cookie de doble envio - requiere verificacion manual "
                "(por ejemplo, reenviar el formulario desde otro origen y confirmar si se acepta)."
            ),
            recommendation=(
                "Agregar un token anti-CSRF unico por sesion (o por solicitud) en un campo oculto, "
                "validado en el servidor antes de procesar el formulario; o exigir un header "
                "personalizado que un sitio atacante no pueda setear en una solicitud cross-site."
            ),
            transaction_id=exchange.transaction_id,
            references=["https://owasp.org/www-community/attacks/csrf"],
        ))
    return findings
