"""Clasificacion de cada hallazgo segun CWE (Common Weakness Enumeration)
y OWASP Top 10 - 2021.

Esto es valor que Burp no da de fabrica: cada rule_id de VulnForgeTH se
asocia a su debilidad (CWE) y a la categoria del OWASP Top 10, para poder
etiquetar los hallazgos, mostrar una cobertura por categoria y que el
informe al cliente hable el lenguaje de los estandares.

El mapa es por `rule_id` EXACTO (los que la herramienta produce de verdad,
verificados contra el codigo) mas unos pocos por PREFIJO para los rule_id
dinamicos (cve-correlation-..., js-secret-..., custom:...). Si un rule_id
no esta mapeado, `classify` devuelve None y la interfaz simplemente no
muestra etiqueta - nunca se inventa una categoria.
"""
from __future__ import annotations

from dataclasses import dataclass

# Categorias del OWASP Top 10 - 2021 (id oficial -> nombre en espanol).
OWASP_2021 = {
    "A01": "A01:2021 - Perdida de control de acceso",
    "A02": "A02:2021 - Fallas criptograficas",
    "A03": "A03:2021 - Inyeccion",
    "A04": "A04:2021 - Diseno inseguro",
    "A05": "A05:2021 - Configuracion de seguridad incorrecta",
    "A06": "A06:2021 - Componentes vulnerables y desactualizados",
    "A07": "A07:2021 - Fallas de identificacion y autenticacion",
    "A08": "A08:2021 - Fallas de integridad de software y datos",
    "A09": "A09:2021 - Fallas de registro y monitoreo",
    "A10": "A10:2021 - Server-Side Request Forgery (SSRF)",
}


@dataclass(frozen=True)
class Classification:
    cwe_id: str  # "CWE-79"
    cwe_name: str
    owasp_id: str  # "A03"

    @property
    def owasp_name(self) -> str:
        return OWASP_2021[self.owasp_id]


def _c(cwe_id: str, cwe_name: str, owasp_id: str) -> Classification:
    return Classification(cwe_id, cwe_name, owasp_id)


# rule_id exacto -> clasificacion.
_BY_RULE_ID: dict[str, Classification] = {
    # --- Inyeccion (A03) ---
    "sqli-error-based": _c("CWE-89", "Inyeccion SQL", "A03"),
    "sqli-boolean-based": _c("CWE-89", "Inyeccion SQL", "A03"),
    "reflected-xss": _c("CWE-79", "Cross-Site Scripting (reflejado)", "A03"),
    "stored-xss": _c("CWE-79", "Cross-Site Scripting (almacenado)", "A03"),
    "command-injection-time-based": _c("CWE-78", "Inyeccion de comandos del SO", "A03"),
    "ssti": _c("CWE-1336", "Inyeccion de plantilla del lado del servidor (SSTI)", "A03"),
    "path-traversal": _c("CWE-22", "Recorrido de rutas (Path Traversal)", "A03"),
    "xxe-confirmed-via-local-collaborator": _c("CWE-611", "Procesamiento de entidades externas XML (XXE)", "A03"),
    # --- Perdida de control de acceso (A01) ---
    "id-manipulation-same-identity": _c("CWE-639", "Referencia directa insegura a objeto (IDOR)", "A01"),
    "authz-profile-access-difference": _c("CWE-285", "Autorizacion incorrecta", "A01"),
    "cors-wildcard-with-credentials": _c("CWE-942", "CORS con comodin y credenciales", "A01"),
    "cors-reflects-request-origin": _c("CWE-346", "Validacion de origen incorrecta (CORS)", "A01"),
    "cors-wildcard-origin": _c("CWE-942", "Politica de origen cruzado permisiva", "A01"),
    # --- SSRF (A10) ---
    "ssrf-confirmed-via-local-collaborator": _c("CWE-918", "Server-Side Request Forgery (SSRF)", "A10"),
    # --- Configuracion de seguridad incorrecta (A05) ---
    "missing-hsts": _c("CWE-319", "Falta Strict-Transport-Security (HSTS)", "A05"),
    "missing-csp": _c("CWE-1021", "Falta Content-Security-Policy", "A05"),
    "missing-frame-protection": _c("CWE-1021", "Falta proteccion contra clickjacking", "A05"),
    "missing-x-content-type-options": _c("CWE-693", "Falta X-Content-Type-Options", "A05"),
    "missing-referrer-policy": _c("CWE-200", "Falta Referrer-Policy", "A05"),
    "mixed-content": _c("CWE-311", "Contenido mixto (recursos HTTP en pagina HTTPS)", "A05"),
    "graphql-introspection-enabled": _c("CWE-16", "Introspeccion GraphQL habilitada", "A05"),
    "HTTP_REQUEST_SMUGGLING_CL_TE": _c("CWE-444", "HTTP Request Smuggling (CL.TE)", "A05"),
    "HTTP_REQUEST_SMUGGLING_TE_CL": _c("CWE-444", "HTTP Request Smuggling (TE.CL)", "A05"),
    # --- Fallas criptograficas / exposicion (A02) ---
    "cookie-missing-secure": _c("CWE-614", "Cookie de sesion sin atributo Secure", "A02"),
    "tls-weak-protocol-version": _c("CWE-327", "Version de protocolo TLS debil", "A02"),
    "tls-certificate-expired": _c("CWE-295", "Certificado TLS vencido", "A02"),
    "tls-certificate-expiring-soon": _c("CWE-295", "Certificado TLS por vencer", "A02"),
    "tls-certificate-not-trusted": _c("CWE-295", "Certificado TLS no confiable", "A02"),
    "tls-certificate-self-signed": _c("CWE-295", "Certificado TLS autofirmado", "A02"),
    "api-sensitive-json-key-exposed": _c("CWE-200", "Exposicion de datos sensibles en JSON", "A02"),
    # --- Fallas de autenticacion / sesion (A07) ---
    "cookie-missing-httponly": _c("CWE-1004", "Cookie de sesion sin atributo HttpOnly", "A07"),
    "cookie-missing-samesite": _c("CWE-1275", "Cookie de sesion sin atributo SameSite", "A07"),
    "cookie-samesite-none-without-secure": _c("CWE-1275", "SameSite=None sin Secure", "A07"),
    # --- Divulgacion de informacion (mayormente A05/A09) ---
    "server-banner-version": _c("CWE-200", "El encabezado Server revela la version", "A05"),
    "x-powered-by-disclosure": _c("CWE-200", "El encabezado X-Powered-By expone tecnologia", "A05"),
    "stack-trace-exposed": _c("CWE-209", "Traza de error expuesta en la respuesta", "A09"),
    "js-sourcemap-reference": _c("CWE-540", "Referencia a sourcemap de JavaScript", "A05"),
}

# Prefijo -> clasificacion, para rule_id dinamicos.
_BY_PREFIX: list[tuple[str, Classification]] = [
    ("cve-correlation-", _c("CWE-1104", "Uso de componente con vulnerabilidad conocida (CVE)", "A06")),
    ("js-secret-", _c("CWE-312", "Secreto o credencial expuesto en JavaScript", "A02")),
]


def classify(rule_id: str) -> Classification | None:
    if not rule_id:
        return None
    exact = _BY_RULE_ID.get(rule_id)
    if exact is not None:
        return exact
    for prefix, classification in _BY_PREFIX:
        if rule_id.startswith(prefix):
            return classification
    return None


def owasp_coverage(rule_ids) -> dict[str, int]:
    """Cuenta cuantos hallazgos caen en cada categoria OWASP. Devuelve el
    dict ordenado por id de categoria (A01..A10), incluyendo en 0 las que
    no aparecieron, para que la vista de cobertura las muestre todas."""
    counts = {owasp_id: 0 for owasp_id in OWASP_2021}
    unmapped = 0
    for rule_id in rule_ids:
        classification = classify(rule_id)
        if classification is None:
            unmapped += 1
        else:
            counts[classification.owasp_id] += 1
    if unmapped:
        counts["sin_clasificar"] = unmapped
    return counts
