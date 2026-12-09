"""Reglas de analisis pasivo: no envian ninguna solicitud nueva, solo
examinan una transaccion HTTP ya registrada (Repeater, Proxy...).

Cada regla documenta que evidencia necesita para generar un hallazgo y
en que nivel de confianza lo deja, siguiendo la seccion 7/9/13 de la
especificacion: la ausencia de un encabezado es un hecho verificable
(CONFIRMED); una coincidencia de CORS con el Origin de una sola
solicitud es apenas un indicio (POTENTIAL) porque no prueba que el
servidor refleje *cualquier* origen.
"""
from __future__ import annotations

import re

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.csrf_analysis import check_csrf_protection
from vulnforge.core.scanner.deserialization_analysis import check_insecure_deserialization_markers
from vulnforge.core.scanner.finding import Finding, PassiveExchange
from vulnforge.core.scanner.jwt_analysis import check_jwt_vulnerabilities
from vulnforge.core.scanner.viewstate_analysis import check_viewstate_mac_protection

_STACK_TRACE_MARKERS = (
    "Traceback (most recent call last)",
    "Fatal error:",
    "Warning: mysql_",
    "System.Exception",
    "   at System.",
    "org.springframework",
    "java.lang.NullPointerException",
    "ORA-00933",
    "Microsoft OLE DB Provider",
)


def _lower_headers(headers: dict) -> dict:
    return {k.lower(): v for k, v in (headers or {}).items()}


def _get(headers_lower: dict, name: str) -> str | None:
    return headers_lower.get(name.lower())


def _finding(
    exchange: PassiveExchange,
    rule_id: str,
    title: str,
    category: str,
    severity: Severity,
    confidence: ConfidenceLevel,
    evidence: str,
    description: str,
    recommendation: str,
    references: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity.value,
        confidence=confidence.value,
        url=exchange.url,
        method=exchange.method,
        evidence=evidence,
        description=description,
        recommendation=recommendation,
        transaction_id=exchange.transaction_id,
        references=references or [],
    )


# ----------------------------------------------------------------------
# Regla 1: encabezados de seguridad ausentes
# ----------------------------------------------------------------------
def check_missing_security_headers(exchange: PassiveExchange) -> list[Finding]:
    headers = _lower_headers(exchange.response_headers)
    content_type = _get(headers, "content-type") or ""
    is_html = "html" in content_type.lower()
    is_https = exchange.url.lower().startswith("https://")

    findings: list[Finding] = []

    if is_https and "strict-transport-security" not in headers:
        findings.append(
            _finding(
                exchange, "missing-hsts", "Falta Strict-Transport-Security (HSTS)",
                "security-headers", Severity.LOW, ConfidenceLevel.CONFIRMED,
                evidence="No se encontro el encabezado Strict-Transport-Security en una respuesta HTTPS.",
                description=(
                    "Sin HSTS, un usuario que acceda por error via HTTP (o cuyo "
                    "trafico sea degradado por un atacante) puede quedar expuesto "
                    "a ataques de intermediario antes de la primera redireccion a HTTPS."
                ),
                recommendation="Agregar 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                references=["https://owasp.org/www-project-secure-headers/"],
            )
        )

    if "x-content-type-options" not in headers:
        findings.append(
            _finding(
                exchange, "missing-x-content-type-options", "Falta X-Content-Type-Options",
                "security-headers", Severity.LOW, ConfidenceLevel.CONFIRMED,
                evidence="No se encontro el encabezado X-Content-Type-Options.",
                description=(
                    "Sin 'nosniff', algunos navegadores pueden intentar adivinar el "
                    "tipo de contenido e interpretar una respuesta de forma distinta "
                    "a la declarada por el servidor."
                ),
                recommendation="Agregar 'X-Content-Type-Options: nosniff'.",
            )
        )

    if is_html and "content-security-policy" not in headers:
        findings.append(
            _finding(
                exchange, "missing-csp", "Falta Content-Security-Policy",
                "security-headers", Severity.LOW, ConfidenceLevel.CONFIRMED,
                evidence="No se encontro el encabezado Content-Security-Policy en una respuesta HTML.",
                description=(
                    "Sin una CSP, el navegador no tiene una capa adicional de "
                    "restriccion sobre que scripts/estilos/origenes puede cargar la pagina."
                ),
                recommendation="Definir una Content-Security-Policy restrictiva para el tipo de aplicacion.",
            )
        )

    if is_html and "x-frame-options" not in headers and "frame-ancestors" not in (
        _get(headers, "content-security-policy") or ""
    ).lower():
        findings.append(
            _finding(
                exchange, "missing-frame-protection", "Falta proteccion contra clickjacking",
                "security-headers", Severity.LOW, ConfidenceLevel.CONFIRMED,
                evidence="No hay X-Frame-Options ni frame-ancestors en la CSP.",
                description="La pagina podria ser embebida en un <iframe> de un sitio de terceros.",
                recommendation="Agregar 'X-Frame-Options: DENY' o una CSP con 'frame-ancestors'.",
            )
        )

    if is_html and "referrer-policy" not in headers:
        findings.append(
            _finding(
                exchange, "missing-referrer-policy", "Falta Referrer-Policy",
                "security-headers", Severity.INFORMATIONAL, ConfidenceLevel.CONFIRMED,
                evidence="No se encontro el encabezado Referrer-Policy.",
                description="Sin esta politica, el navegador usa su comportamiento por defecto al enviar el Referer.",
                recommendation="Definir 'Referrer-Policy' explicitamente (ej. 'strict-origin-when-cross-origin').",
            )
        )

    return findings


# ----------------------------------------------------------------------
# Regla 2: configuracion de cookies
# ----------------------------------------------------------------------
def _parse_set_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    name = parts[0].split("=", 1)[0] if parts else ""
    attrs = {"name": name, "secure": False, "httponly": False, "samesite": None}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
        else:
            key, value = part, "true"
        key_lower = key.strip().lower()
        if key_lower == "secure":
            attrs["secure"] = True
        elif key_lower == "httponly":
            attrs["httponly"] = True
        elif key_lower == "samesite":
            attrs["samesite"] = value.strip()
    return attrs


def check_cookie_security(exchange: PassiveExchange) -> list[Finding]:
    headers = _lower_headers(exchange.response_headers)
    raw_cookie = _get(headers, "set-cookie")
    if not raw_cookie:
        return []

    cookie = _parse_set_cookie(raw_cookie)
    is_https = exchange.url.lower().startswith("https://")
    findings: list[Finding] = []
    cookie_name = cookie["name"] or "(sin nombre)"

    if is_https and not cookie["secure"]:
        findings.append(
            _finding(
                exchange, "cookie-missing-secure", f"Cookie '{cookie_name}' sin atributo Secure",
                "cookie-security", Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                evidence=f"Set-Cookie: {raw_cookie[:300]}",
                description="La cookie puede enviarse por una conexion HTTP sin cifrar.",
                recommendation="Agregar el atributo 'Secure' a la cookie.",
            )
        )

    if not cookie["httponly"]:
        findings.append(
            _finding(
                exchange, "cookie-missing-httponly", f"Cookie '{cookie_name}' sin atributo HttpOnly",
                "cookie-security", Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                evidence=f"Set-Cookie: {raw_cookie[:300]}",
                description="JavaScript del lado del cliente puede leer esta cookie (riesgo si hay XSS).",
                recommendation="Agregar el atributo 'HttpOnly', salvo que la cookie deba ser leida por JS.",
            )
        )

    samesite = cookie["samesite"]
    if samesite is None:
        findings.append(
            _finding(
                exchange, "cookie-missing-samesite", f"Cookie '{cookie_name}' sin atributo SameSite",
                "cookie-security", Severity.LOW, ConfidenceLevel.CONFIRMED,
                evidence=f"Set-Cookie: {raw_cookie[:300]}",
                description="Sin SameSite explicito, el comportamiento depende del navegador del usuario.",
                recommendation="Definir 'SameSite=Lax' o 'SameSite=Strict' segun el caso de uso.",
            )
        )
    elif samesite.lower() == "none" and not cookie["secure"]:
        findings.append(
            _finding(
                exchange, "cookie-samesite-none-without-secure",
                f"Cookie '{cookie_name}' con SameSite=None sin Secure",
                "cookie-security", Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                evidence=f"Set-Cookie: {raw_cookie[:300]}",
                description="SameSite=None sin Secure es invalido en navegadores modernos y puede ser ignorado.",
                recommendation="Agregar 'Secure' cuando se use 'SameSite=None'.",
            )
        )

    return findings


# ----------------------------------------------------------------------
# Regla 3: CORS potencialmente inseguro
# ----------------------------------------------------------------------
def check_cors_misconfiguration(exchange: PassiveExchange) -> list[Finding]:
    headers = _lower_headers(exchange.response_headers)
    acao = _get(headers, "access-control-allow-origin")
    if not acao:
        return []

    acac = (_get(headers, "access-control-allow-credentials") or "").strip().lower() == "true"
    request_origin = _get(_lower_headers(exchange.request_headers), "origin")

    findings: list[Finding] = []

    if acao == "*" and acac:
        findings.append(
            _finding(
                exchange, "cors-wildcard-with-credentials",
                "CORS: origen comodin junto con credenciales permitidas",
                "cors", Severity.HIGH, ConfidenceLevel.CONFIRMED,
                evidence=f"Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: true",
                description=(
                    "Combinar '*' con Allow-Credentials: true es invalido segun la "
                    "especificacion CORS (los navegadores lo rechazan), pero indica "
                    "una configuracion descuidada que suele acompañarse de reflejo de "
                    "origen en otras rutas."
                ),
                recommendation="Nunca combinar un origen comodin con credenciales; usar una lista explicita de origenes.",
            )
        )
    elif acao == "*":
        findings.append(
            _finding(
                exchange, "cors-wildcard-origin", "CORS abierto a cualquier origen",
                "cors", Severity.INFORMATIONAL, ConfidenceLevel.INFORMATIVE,
                evidence="Access-Control-Allow-Origin: *",
                description="Cualquier sitio puede leer esta respuesta via fetch/XHR (sin credenciales).",
                recommendation="Confirmar que la respuesta no contiene datos sensibles antes de permitir cualquier origen.",
            )
        )
    elif request_origin and acao == request_origin:
        severity = Severity.HIGH if acac else Severity.MEDIUM
        findings.append(
            _finding(
                exchange, "cors-reflects-request-origin",
                "CORS: el servidor refleja el Origin de la solicitud",
                "cors", severity, ConfidenceLevel.POTENTIAL,
                evidence=f"Origin enviado: {request_origin}  ->  Access-Control-Allow-Origin: {acao}"
                + (" ; Access-Control-Allow-Credentials: true" if acac else ""),
                description=(
                    "La respuesta refleja exactamente el Origin de esta solicitud. "
                    "Esto es apenas un indicio con una sola muestra: hay que probar "
                    "con un Origin arbitrario para confirmar si el servidor refleja "
                    "cualquier origen o solo permite una lista legitima que "
                    "coincidentemente incluye este."
                ),
                recommendation="Verificar activamente con un Origin de prueba no confiable antes de reportar como confirmado.",
            )
        )

    return findings


# ----------------------------------------------------------------------
# Regla 4: divulgacion de informacion
# ----------------------------------------------------------------------
_VERSION_RE = re.compile(r"\d+\.\d+")


def check_information_disclosure(exchange: PassiveExchange) -> list[Finding]:
    headers = _lower_headers(exchange.response_headers)
    findings: list[Finding] = []

    server = _get(headers, "server")
    if server and _VERSION_RE.search(server):
        findings.append(
            _finding(
                exchange, "server-banner-version", "El encabezado Server revela una version",
                "information-disclosure", Severity.INFORMATIONAL, ConfidenceLevel.INFORMATIVE,
                evidence=f"Server: {server}",
                description="Conocer la version exacta del software puede facilitar buscar vulnerabilidades conocidas.",
                recommendation="Suprimir o genericizar el encabezado Server en el servidor/proxy.",
            )
        )

    powered_by = _get(headers, "x-powered-by")
    if powered_by:
        findings.append(
            _finding(
                exchange, "x-powered-by-disclosure", "El encabezado X-Powered-By expone tecnologia",
                "information-disclosure", Severity.INFORMATIONAL, ConfidenceLevel.INFORMATIVE,
                evidence=f"X-Powered-By: {powered_by}",
                description="Revela el framework/lenguaje del backend.",
                recommendation="Eliminar el encabezado X-Powered-By.",
            )
        )

    body = exchange.response_body or ""
    for marker in _STACK_TRACE_MARKERS:
        if marker in body:
            findings.append(
                _finding(
                    exchange, "stack-trace-exposed", "Posible traza de error expuesta en la respuesta",
                    "information-disclosure", Severity.MEDIUM, ConfidenceLevel.POTENTIAL,
                    evidence=f"Se encontro el indicador {marker!r} en el cuerpo de la respuesta.",
                    description=(
                        "El cuerpo contiene un patron habitual de trazas de error de "
                        "servidor, que puede revelar rutas internas, consultas SQL o "
                        "version del framework."
                    ),
                    recommendation="Desactivar el modo debug/desarrollo en produccion y mostrar errores genericos al usuario.",
                )
            )
            break  # un hallazgo por transaccion es suficiente para esta regla

    return findings


# ----------------------------------------------------------------------
# Regla 5: contenido mixto HTTP dentro de una pagina HTTPS
# ----------------------------------------------------------------------
_MIXED_CONTENT_RE = re.compile(r'(?:src|href)\s*=\s*["\']http://[^"\']+["\']', re.IGNORECASE)


def check_mixed_content(exchange: PassiveExchange) -> list[Finding]:
    if not exchange.url.lower().startswith("https://"):
        return []
    headers = _lower_headers(exchange.response_headers)
    if "html" not in (_get(headers, "content-type") or "").lower():
        return []

    matches = _MIXED_CONTENT_RE.findall(exchange.response_body or "")
    if not matches:
        return []

    return [
        _finding(
            exchange, "mixed-content", "Contenido mixto: recursos HTTP en una pagina HTTPS",
            "transport-security", Severity.MEDIUM, ConfidenceLevel.POTENTIAL,
            evidence=f"{len(matches)} referencia(s) a recursos http:// en una pagina https://.",
            description=(
                "Un recurso cargado por HTTP dentro de una pagina HTTPS puede ser "
                "interceptado o modificado por un atacante en la red (y muchos "
                "navegadores bloquean contenido activo mixto)."
            ),
            recommendation="Servir todos los recursos (scripts, hojas de estilo, imagenes) por HTTPS.",
        )
    ]


# ----------------------------------------------------------------------
# Regla 6: listado de directorios expuesto (autoindex de Apache/nginx,
# o el listado por defecto de http.server/Django en modo debug).
# Exige DOS marcadores a la vez (titulo de listado + "Parent Directory"
# o un indicador equivalente) para no confundir una pagina que
# legitimamente se llame "Index of articles" con un autoindex real.
# ----------------------------------------------------------------------
_DIRECTORY_LISTING_SIGNATURE_PAIRS = (
    ("<title>index of", "parent directory"),  # Apache / nginx autoindex
    ("directory listing for /", "<hr>"),  # Python http.server / wsgiref
)


def check_directory_listing_exposed(exchange: PassiveExchange) -> list[Finding]:
    headers = _lower_headers(exchange.response_headers)
    if "html" not in (_get(headers, "content-type") or "").lower():
        return []

    body_lower = (exchange.response_body or "").lower()
    for primary, secondary in _DIRECTORY_LISTING_SIGNATURE_PAIRS:
        if primary in body_lower and secondary in body_lower:
            return [
                _finding(
                    exchange, "directory-listing-exposed", "Listado de directorios expuesto",
                    "information-disclosure", Severity.MEDIUM, ConfidenceLevel.POTENTIAL,
                    evidence=f"La respuesta contiene los marcadores {primary!r} y {secondary!r} tipicos de un autoindex.",
                    description=(
                        "El servidor devuelve un listado automatico del contenido de un "
                        "directorio en vez de una pagina de aplicacion. Puede revelar "
                        "archivos de backup, codigo fuente, configuraciones o datos que no "
                        "estaban pensados para ser accedidos directamente."
                    ),
                    recommendation=(
                        "Desactivar el autoindex del servidor web (Apache: 'Options -Indexes'; "
                        "nginx: 'autoindex off;') o colocar un index.html en cada directorio publico."
                    ),
                )
            ]
    return []


ALL_RULES = (
    check_missing_security_headers,
    check_cookie_security,
    check_cors_misconfiguration,
    check_information_disclosure,
    check_mixed_content,
    check_jwt_vulnerabilities,
    check_csrf_protection,
    check_insecure_deserialization_markers,
    check_viewstate_mac_protection,
    check_directory_listing_exposed,
)
