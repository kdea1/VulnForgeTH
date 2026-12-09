"""Analisis de archivos JavaScript ya descargados: correlaciona
FUENTES de datos controlables por el atacante (location.hash,
document.referrer, window.name, ...) con SINKS peligrosos (eval,
innerHTML, document.write, ...) que aparecen CERCA en el mismo archivo.

Diferencia con `js_sinks`: ese modulo senala que un sink EXISTE en
alguna parte del archivo (confianza INFORMATIVE) y le pide al analista
que siga el flujo a mano. Este busca el paso siguiente: una fuente de
taint conocida a pocos caracteres de ese sink, que es exactamente la
forma de un XSS basado en DOM. Sigue siendo una heuristica (que
aparezcan cerca en el texto NO prueba que el dato fluya de uno a otro),
por eso la confianza queda en POTENTIAL, nunca CONFIRMED - pero es una
senal bastante mas fuerte que el sink solo.

Pasivo: no envia nada nuevo, solo lee el cuerpo ya descargado.
"""
from __future__ import annotations

import re

from vulnforge.core.jsanalysis._common import content_type_of, looks_like_js
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding

# Fuentes de taint del lado del cliente: valores que un atacante puede
# influir desde fuera (la URL, la pagina que enlaza, el nombre de la
# ventana, un mensaje postMessage). Se exige el acceso ESPECIFICO
# (location.hash, document.referrer, window.name, ...): un `location` a
# secas NO cuenta, porque en apps modernas suele ser una variable local
# (ej. el useLocation() de React Router), no el window.location del DOM
# -incluirlo generaba un falso positivo sistematico en bundles de React.
_SOURCE_RE = re.compile(
    r"location\s*\.\s*(?:hash|search|href|pathname)"
    r"|document\s*\.\s*(?:URL|documentURI|baseURI|referrer|cookie)"
    r"|window\s*\.\s*name\b"
    r"|\bevent\s*\.\s*data\b",
)

# Sinks que ejecutan codigo o inyectan HTML sin escapar. (rule_id, regex,
# titulo corto, severidad si hay fuente cerca).
_SINKS = (
    ("eval", re.compile(r"(?<![\w.])eval\s*\("), "eval()", Severity.HIGH.value),
    ("function-constructor", re.compile(r"(?<![\w.])new\s+Function\s*\("), "new Function()", Severity.HIGH.value),
    ("document-write", re.compile(r"document\s*\.\s*write(?:ln)?\s*\("), "document.write()", Severity.HIGH.value),
    (
        "inner-html",
        re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*"),
        "innerHTML/outerHTML",
        Severity.HIGH.value,
    ),
    (
        "insert-adjacent-html",
        re.compile(r"\.insertAdjacentHTML\s*\("),
        "insertAdjacentHTML()",
        Severity.HIGH.value,
    ),
    ("jquery-html", re.compile(r"\.html\s*\("), "jQuery .html()", Severity.MEDIUM.value),
)

# Limites de sentencia: un flujo fuente->sink real vive en la MISMA
# sentencia/expresion (ej. `el.innerHTML = location.hash;`). Se acota la
# busqueda de la fuente a la sentencia que contiene al sink -delimitada
# por ; { } o salto de linea- en vez de una ventana fija de caracteres.
# Antes una ventana de ~160/60 chars cruzaba sentencias y correlacionaba
# cosas no relacionadas (`el.innerHTML = seguro; var u = location.hash;`
# disparaba un falso positivo).
_STATEMENT_BOUNDARY = ";{}\n\r"


def _statement_bounds(body: str, start: int, end: int) -> tuple[int, int]:
    left = start
    while left > 0 and body[left - 1] not in _STATEMENT_BOUNDARY:
        left -= 1
    right = end
    while right < len(body) and body[right] not in _STATEMENT_BOUNDARY:
        right += 1
    return left, right


# Palabras (ya separadas por camelCase / _ / -) que por si solas marcan
# una clave de web storage como sensible.
_STORAGE_SENSITIVE_WORDS = {
    "token", "jwt", "secret", "password", "passwd", "pwd",
    "apikey", "credential", "credentials", "bearer",
}
# Pares adyacentes sensibles cuyas palabras, por separado, son demasiado
# genericas ("session", "auth", "access", "id", ...).
_STORAGE_SENSITIVE_PHRASES = {
    ("access", "token"), ("refresh", "token"), ("id", "token"),
    ("auth", "token"), ("session", "token"), ("session", "id"),
    ("session", "key"), ("api", "key"), ("private", "key"),
    ("secret", "key"), ("auth", "key"),
}
# Claves que, como palabra UNICA exacta, ya son sensibles.
_STORAGE_SENSITIVE_WHOLE = {
    "auth", "session", "token", "jwt", "secret", "password", "credential", "bearer",
}

_STORAGE_KEY_RE = re.compile(
    r"""(?:local|session)Storage\s*(?:\.\s*setItem\s*\(\s*|\[\s*)['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


def _split_key_words(key: str) -> list[str]:
    """Separa una clave en palabras por camelCase, _ y -, en minuscula:
    'authToken' -> ['auth', 'token'], 'access_token' -> ['access',
    'token'], 'author' -> ['author']."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", key)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def _storage_key_is_sensitive(key: str) -> bool:
    """True si el NOMBRE de la clave contiene un termino sensible como
    PALABRA (no como substring). Asi 'author' (no es 'auth'),
    'tokenizerConfig' (no es 'token') ni 'sessionCount' ('session' sola
    es demasiado generica) dan falso positivo, pero 'auth_token',
    'jwt' o 'accessToken' si se marcan."""
    words = _split_key_words(key)
    if not words:
        return False
    if len(words) == 1 and words[0] in _STORAGE_SENSITIVE_WHOLE:
        return True
    if any(w in _STORAGE_SENSITIVE_WORDS for w in words):
        return True
    return any(pair in _STORAGE_SENSITIVE_PHRASES for pair in zip(words, words[1:]))


def _snippet(body: str, start: int, end: int) -> str:
    return body[max(0, start - 20):end + 20].strip()


def check_js_dom_xss_flows(
    method: str, url: str, response_headers: dict, response_body: str, transaction_id: int | None
) -> list[Finding]:
    if not looks_like_js(url, content_type_of(response_headers)):
        return []

    body = response_body or ""
    findings: list[Finding] = []
    seen_rule_ids: set[str] = set()

    for rule_id, sink_re, sink_label, severity in _SINKS:
        for sink in sink_re.finditer(body):
            stmt_start, stmt_end = _statement_bounds(body, sink.start(), sink.end())
            source = _SOURCE_RE.search(body, stmt_start, stmt_end)
            if source is None:
                continue
            full_rule_id = f"js-dom-xss-{rule_id}"
            if full_rule_id in seen_rule_ids:
                break
            seen_rule_ids.add(full_rule_id)
            findings.append(
                Finding(
                    rule_id=full_rule_id,
                    title=f"Posible XSS basado en DOM: fuente controlable cerca de {sink_label}",
                    category="js-dom-xss",
                    severity=severity,
                    confidence=ConfidenceLevel.POTENTIAL.value,
                    url=url, method=method,
                    evidence=(
                        f"Fuente '{source.group(0).strip()}' a pocos caracteres del sink {sink_label}: "
                        f"...{_snippet(body, sink.start(), sink.end())}..."
                    ),
                    description=(
                        f"Una fuente de datos controlable por el atacante ({source.group(0).strip()}) "
                        f"aparece muy cerca del sink {sink_label} en el mismo archivo. Esa es la forma "
                        "tipica de un XSS basado en DOM: el valor de la URL/referrer/etc. termina "
                        "ejecutandose o inyectandose como HTML sin escapar. Que aparezcan cerca en el "
                        "texto NO prueba que el dato fluya de uno al otro (podrian ser dos usos "
                        "independientes) - confirmar el flujo manualmente, pero es una senal mucho mas "
                        "fuerte que la sola presencia del sink."
                    ),
                    recommendation=(
                        "Seguir el flujo desde la fuente hasta el sink; si un valor controlable llega "
                        "sin sanitizar, escaparlo (textContent en vez de innerHTML, DOMPurify, o el "
                        "escapado del framework) o no pasarlo nunca a un sink que ejecute/inyecte."
                    ),
                    transaction_id=transaction_id,
                    engine="js",
                )
            )
            break

    sensitive_key = next(
        (m.group(1) for m in _STORAGE_KEY_RE.finditer(body) if _storage_key_is_sensitive(m.group(1))),
        None,
    )
    if sensitive_key is not None:
        findings.append(
            Finding(
                rule_id="js-sensitive-data-in-web-storage",
                title="Dato sensible guardado en localStorage/sessionStorage",
                category="js-dom-xss",
                severity=Severity.MEDIUM.value,
                confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method,
                evidence=f"Clave con nombre sensible: '{sensitive_key}'",
                description=(
                    "El codigo guarda bajo una clave de nombre sensible (token, secret, jwt, auth, "
                    "session, apikey, ...) en localStorage/sessionStorage, que es accesible por "
                    "cualquier JavaScript del mismo origen - incluido el inyectado por un XSS. A "
                    "diferencia de una cookie HttpOnly, no hay forma de protegerlo del script de la "
                    "pagina. El nombre de la clave sugiere que es sensible, pero confirmar que el "
                    "valor guardado sea realmente un secreto reutilizable antes de reportar."
                ),
                recommendation=(
                    "Guardar tokens de sesion en una cookie con HttpOnly+Secure+SameSite en vez de en "
                    "web storage; si tiene que vivir en el cliente, acotar su alcance y vida util."
                ),
                transaction_id=transaction_id,
                engine="js",
            )
        )

    return findings
