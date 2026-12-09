"""Deteccion de Subdomain Takeover: un registro CNAME que apunta a un
servicio externo (S3, GitHub Pages, Heroku, Azure, etc.) cuyo recurso
ya no existe -desprovisionado o nunca reclamado- es una ventana real
para que un atacante registre ESE MISMO recurso en el proveedor y
sirva contenido propio bajo el dominio de la victima (phishing con el
dominio "legitimo", robo de cookies de ese dominio, etc.).

Esta implementacion NUNCA intenta registrar el recurso en el proveedor
externo - eso seria una accion real contra un tercero (el proveedor
cloud), fuera del alcance autorizado de auditar al CLIENTE. Solo
confirma el indicio via una huella de texto conocida en la respuesta
HTTP del host (documentadas publicamente por cada proveedor para este
proposito exacto), y deja la verificacion/explotacion real -que
implica crear una cuenta en ese proveedor- como una decision manual
del analista.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from vulnforge.core.dnsrecon.resolver import resolve_domain
from vulnforge.core.scope_manager import ScopeManager

# (fragmento del CNAME, nombre del proveedor, huella de texto de un
# recurso desprovisionado/no reclamado en ese proveedor). Fuentes
# publicas conocidas (ej. el proyecto "can-i-take-over-xyz" de
# EdOverflow), acotadas a los proveedores mas comunes.
_FINGERPRINTS: tuple[tuple[str, str, str], ...] = (
    ("github.io", "GitHub Pages", "there isn't a github pages site here"),
    ("herokuapp.com", "Heroku", "no such app"),
    ("herokudns.com", "Heroku", "no such app"),
    ("s3.amazonaws.com", "Amazon S3", "nosuchbucket"),
    ("s3-website", "Amazon S3", "nosuchbucket"),
    ("cloudfront.net", "Amazon CloudFront", "bad request"),
    ("azurewebsites.net", "Azure App Service", "404 web site not found"),
    ("trafficmanager.net", "Azure Traffic Manager", "404 web site not found"),
    ("ghost.io", "Ghost(Pro)", "the thing you were looking for is no longer here"),
    ("surge.sh", "Surge.sh", "project not found"),
    ("readme.io", "ReadMe.io", "project doesnt exist"),
    ("fastly.net", "Fastly", "fastly error: unknown domain"),
    ("wordpress.com", "WordPress.com", "do you want to register"),
    ("pantheonsite.io", "Pantheon", "the gods are wise"),
    ("zendesk.com", "Zendesk", "help center closed"),
    ("tumblr.com", "Tumblr", "whatever you were looking for doesn't currently exist"),
    ("statuspage.io", "Statuspage", "you are being redirected"),
    ("myshopify.com", "Shopify", "sorry, this shop is currently unavailable"),
    ("bitbucket.io", "Bitbucket Pages", "repository not found"),
    ("netlify.app", "Netlify", "not found - request id"),
)


@dataclass
class TakeoverCandidate:
    cname: str
    provider: str
    fingerprint_matched: str


@dataclass
class SubdomainTakeoverResult:
    domain: str
    cnames: list[str]
    candidate: TakeoverCandidate | None
    note: str


def _match_fingerprint_provider(cname: str) -> tuple[str, str] | None:
    lowered = cname.lower()
    for fragment, provider, fingerprint in _FINGERPRINTS:
        if fragment in lowered:
            return provider, fingerprint
    return None


def check_subdomain_takeover(
    domain: str,
    scope_manager: ScopeManager,
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 10.0,
) -> SubdomainTakeoverResult:
    decision = scope_manager.check_host(domain)
    if not decision.allowed:
        return SubdomainTakeoverResult(
            domain=domain, cnames=[], candidate=None, note=f"Fuera de alcance: {decision.reason}"
        )

    dns_result = resolve_domain(domain, scope_manager, record_types=("CNAME",))
    cnames = dns_result.records.get("CNAME", [])
    if not cnames:
        return SubdomainTakeoverResult(
            domain=domain, cnames=[], candidate=None, note="El dominio no tiene registro CNAME."
        )

    for cname in cnames:
        match = _match_fingerprint_provider(cname)
        if match is None:
            continue
        provider, fingerprint = match
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, transport=transport) as client:
                response = client.get(f"http://{domain}/")
        except httpx.HTTPError as exc:
            return SubdomainTakeoverResult(
                domain=domain, cnames=cnames, candidate=None,
                note=f"El CNAME apunta a {provider} ({cname}) pero no se pudo contactar el host: {exc}",
            )
        if fingerprint in response.text.lower():
            return SubdomainTakeoverResult(
                domain=domain, cnames=cnames,
                candidate=TakeoverCandidate(cname=cname, provider=provider, fingerprint_matched=fingerprint),
                note=(
                    f"El CNAME apunta a {provider} ({cname}), y la respuesta HTTP contiene la huella "
                    f"de un recurso desprovisionado/no reclamado ({fingerprint!r}). Esto es un indicio "
                    "fuerte de subdomain takeover - NO se intento reclamar el recurso en el proveedor "
                    "externo (requeriria crear una cuenta alli, fuera del alcance de esta auditoria); "
                    "verificar manualmente antes de reportarlo como confirmado."
                ),
            )

    return SubdomainTakeoverResult(
        domain=domain, cnames=cnames, candidate=None,
        note=f"El dominio tiene CNAME(s) {cnames} pero ninguno coincide con un proveedor conocido o huella de desprovisionado.",
    )
