"""Patrones de cadena de ataque concretos, definidos sobre los rule_id
y categorias REALES que ya producen los motores pasivo y activo de
VulnForge (ver scanner/passive/rules.py y scanner/active/rules.py) -
para que de verdad disparen contra hallazgos reales, no solo en teoria.
"""
from __future__ import annotations

from vulnforge.core.chains.engine import ChainPattern, ChainStep


def _rule_in(*rule_ids: str):
    rule_set = set(rule_ids)
    return lambda finding: getattr(finding, "rule_id", "") in rule_set


def _cors_allows_credentials(finding) -> bool:
    rule_id = getattr(finding, "rule_id", "")
    if rule_id == "cors-wildcard-with-credentials":
        return True
    if rule_id == "cors-reflects-request-origin":
        # La regla pasiva sube la severidad a HIGH especificamente cuando
        # Access-Control-Allow-Credentials es true (ver check_cors en
        # scanner/passive/rules.py) - se usa como proxy de esa condicion
        # porque el Finding generico no guarda el encabezado crudo.
        severity = getattr(finding, "severity", "")
        severity = severity.value if hasattr(severity, "value") else severity
        return severity == "high"
    return False


DEFAULT_PATTERNS: list[ChainPattern] = [
    ChainPattern(
        chain_id="xss-to-session-hijack",
        name="XSS + cookie de sesion sin HttpOnly -> secuestro de sesion",
        severity="critical",
        impact=(
            "El XSS permite ejecutar JavaScript arbitrario en el navegador de otro usuario; "
            "como la cookie de sesion no tiene HttpOnly, ese JavaScript puede leerla directamente "
            "con document.cookie y enviarla a un servidor del atacante, que la reutiliza para "
            "hacerse pasar por la victima sin necesitar su contrasena. Cada pieza por separado ya "
            "es un hallazgo; juntas en el mismo host dan un camino completo a secuestro de sesion. "
            "Confirmar manualmente exfiltrando una cookie de prueba antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("XSS explotable (reflejado o almacenado)", _rule_in("reflected-xss", "stored-xss")),
            ChainStep("Cookie de sesion sin HttpOnly", _rule_in("cookie-missing-httponly")),
        ],
    ),
    ChainPattern(
        chain_id="cors-credentials-to-idor-exfil",
        name="CORS con credenciales + control de acceso roto -> exfiltracion cross-origin",
        severity="critical",
        impact=(
            "Un sitio controlado por el atacante puede hacer que el navegador de la victima "
            "mande una solicitud CREDENCIADA (con su sesion) al endpoint con control de acceso "
            "roto, y el CORS permisivo deja que ese sitio LEA la respuesta - exfiltrando datos de "
            "otros usuarios sin que la victima note nada. Confirmar manualmente desde un origen de "
            "prueba antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("CORS permite un origen con credenciales", _cors_allows_credentials),
            ChainStep(
                "Control de acceso roto (IDOR/BOLA)",
                _rule_in("id-manipulation-same-identity", "authz-profile-access-difference"),
            ),
        ],
    ),
    ChainPattern(
        chain_id="sqli-with-error-disclosure",
        name="SQL Injection + traza de error expuesta -> explotacion mas rapida",
        severity="critical",
        impact=(
            "La inyeccion SQL ya es explotable por si sola; la traza de error expuesta en las "
            "respuestas del mismo host revela el motor de base de datos, nombres de tabla/columna "
            "u otra informacion que acelera notablemente construir un payload de extraccion de "
            "datos a medida, en vez de tener que adivinarlo a ciegas."
        ),
        steps=[
            ChainStep("SQL Injection confirmada", _rule_in("sqli-error-based", "sqli-boolean-based")),
            ChainStep("Traza de error / informacion interna expuesta", _rule_in("stack-trace-exposed")),
        ],
    ),
    ChainPattern(
        chain_id="mass-assignment-to-privilege-escalation",
        name="Mass Assignment + control de acceso roto -> escalada de privilegios",
        severity="critical",
        impact=(
            "El Mass Assignment permite setear campos que el cliente no deberia poder tocar (ej. "
            "role, is_admin, balance) en la MISMA solicitud donde el control de acceso roto permite "
            "apuntar al registro de OTRO usuario (o al propio sin autorizacion real). Juntas, un "
            "atacante puede escalar privilegios propios o ajenos en un solo paso, en vez de solo "
            "poder tocar campos no autorizados de su propio registro. Confirmar manualmente "
            "elevando un campo sensible real antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("Mass Assignment (campo no autorizado aceptado)", _rule_in("mass-assignment-reflected")),
            ChainStep("Control de acceso roto (IDOR/BOLA)", _rule_in("id-manipulation-same-identity")),
        ],
    ),
    ChainPattern(
        chain_id="crlf-to-cache-poisoning",
        name="CRLF Injection + cache poisoning -> HTTP Response Splitting envenena el cache de TODOS los visitantes",
        severity="critical",
        impact=(
            "El CRLF Injection permite inyectar encabezados/cuerpo arbitrarios en la respuesta "
            "(HTTP Response Splitting); si esa misma ruta tambien cachea respuestas sin tener en "
            "cuenta la parte manipulada (cache poisoning), la respuesta envenenada queda servida "
            "a CUALQUIER visitante posterior que pida esa URL desde el cache, no solo al atacante - "
            "el mismo primitivo de Response Splitting que normalmente afecta una sola victima pasa "
            "a afectar a todos. Confirmar manualmente que la respuesta envenenada persiste en "
            "una segunda solicitud limpia antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("CRLF Injection / HTTP Response Splitting", _rule_in("crlf-injection")),
            ChainStep(
                "Cache poisoning (encabezado no incluido en la clave de cache)",
                _rule_in("cache-poisoning-unkeyed-header", "web-cache-deception"),
            ),
        ],
    ),
    ChainPattern(
        chain_id="host-header-injection-to-password-reset-poisoning",
        name="Host Header Injection + Open Redirect -> envenenamiento de restablecimiento de contrasena",
        severity="critical",
        impact=(
            "Si la aplicacion confia en el encabezado Host para construir enlaces (ej. el link de "
            "restablecimiento de contrasena que se manda por email) y ADEMAS existe un Open "
            "Redirect en el mismo host, un atacante puede: 1) pedir el reset de la victima con un "
            "Host manipulado para que el link apunte a un dominio propio, o 2) si el backend valida "
            "el Host pero no el destino del redirect, usar el Open Redirect para desviar el token "
            "de reset hacia un servidor propio igual. En ambos casos el resultado es tomar control "
            "de la cuenta de la victima sin su contrasena. Confirmar manualmente disparando un "
            "reset real con el Host manipulado antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("Host Header Injection", _rule_in("host-header-injection")),
            ChainStep("Open Redirect", _rule_in("open-redirect")),
        ],
    ),
    ChainPattern(
        chain_id="prototype-pollution-to-xss",
        name="Prototype Pollution + XSS reflejado -> gadget de ejecucion de script",
        severity="critical",
        impact=(
            "La Prototype Pollution por si sola solo prueba que se puede contaminar el prototipo "
            "de Object; necesita un 'gadget' del lado del cliente que LEA una propiedad contaminada "
            "y la use en un sink peligroso para convertirse en algo explotable. Que el mismo host "
            "tambien tenga un XSS reflejado confirmado es un fuerte indicio de que existe un flujo "
            "de datos del cliente al DOM que podria servir de gadget - investigar manualmente si la "
            "propiedad contaminada llega al mismo punto de inyeccion antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("Prototype Pollution reflejada", _rule_in("prototype-pollution-reflected")),
            ChainStep("XSS reflejado confirmado", _rule_in("reflected-xss")),
        ],
    ),
    # --- Cadenas CROSS-SUBDOMINIO (scope="site") -------------------------
    # Combinan hallazgos de subdominios HERMANOS del mismo dominio
    # registrable. El agrupado por host exacto (los patrones de arriba)
    # nunca podia verlas, y son caminos reales: controlar un subdominio
    # (via takeover) alcanza cookies y origenes CORS del dominio padre.
    ChainPattern(
        chain_id="subdomain-takeover-to-session-theft",
        name="Subdomain Takeover + cookie de sesion alcanzada al dominio padre -> robo/fijacion de sesion cross-subdominio",
        severity="critical",
        scope="site",
        cross_host_only=True,
        impact=(
            "Un subdominio tomado por el atacante (takeover) y una cookie de sesion debil en OTRO "
            "subdominio del mismo dominio registrable son, juntos, un camino a robo de sesion entre "
            "subdominios: si la cookie esta alcanzada al dominio padre (Domain=.ejemplo.com, no "
            "host-only ni con prefijo __Host-), el navegador la manda tambien al subdominio tomado -y "
            "el atacante, que ahora controla ese subdominio, la recibe- o puede fijar/inyectar cookies "
            "de .ejemplo.com desde ahi (fijacion de sesion). CONFIRMAR manualmente que la cookie de "
            "sesion realmente este alcanzada al dominio padre (no host-only / __Host-) antes de "
            "reportarlo: si es host-only, esta cadena NO aplica."
        ),
        steps=[
            ChainStep("Subdomain takeover (subdominio bajo control del atacante)",
                      _rule_in("subdomain-takeover-candidate")),
            ChainStep(
                "Cookie de sesion debil en un subdominio hermano",
                _rule_in("cookie-missing-httponly", "cookie-missing-secure", "cookie-missing-samesite"),
            ),
        ],
    ),
    ChainPattern(
        chain_id="subdomain-takeover-to-cors-exfil",
        name="Subdomain Takeover + CORS que confia en subdominios -> exfiltracion cross-origin credenciada",
        severity="critical",
        scope="site",
        cross_host_only=True,
        impact=(
            "Un subdominio tomado por el atacante (takeover) sirve como ORIGEN controlado; si una API "
            "en otro subdominio del mismo dominio registrable refleja el Origin de la solicitud con "
            "Access-Control-Allow-Credentials (CORS permisivo), ese subdominio tomado pasa a ser un "
            "origen de confianza que puede hacer lecturas cross-origin CREDENCIADAS contra la API y "
            "exfiltrar datos de la sesion de la victima. CONFIRMAR manualmente que la API realmente "
            "aceptaria el Origin del subdominio tomado antes de reportarlo como cierto."
        ),
        steps=[
            ChainStep("Subdomain takeover (origen bajo control del atacante)",
                      _rule_in("subdomain-takeover-candidate")),
            ChainStep("API con CORS credenciado que refleja el Origin", _cors_allows_credentials),
        ],
    ),
]
