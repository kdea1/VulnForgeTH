"""Analisis de archivos JavaScript ya descargados: busqueda heuristica
de "sinks" peligrosos - lugares donde el codigo pasa una cadena a un
contexto que la ejecuta o la inyecta en el DOM sin escapar (eval,
innerHTML, document.write, el constructor Function, dangerouslySetInnerHTML
de React) o donde escucha mensajes postMessage sin validar el origen.

Pasivo (no envia nada nuevo) y deliberadamente conservador: la sola
presencia de `eval(` o `.innerHTML =` en un archivo NO prueba que haya
una inyeccion explotable - puede recibir solo datos de confianza. Por
eso cada hallazgo queda en confianza INFORMATIVE o POTENTIAL (nunca
CONFIRMED) y se limita a senalar DONDE mirar: requiere que el analista
siga el flujo de datos manualmente (o con el Proxy/Repeater) para
confirmar que un valor controlado por el atacante llega a ese sink.
"""
from __future__ import annotations

import re

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding

# (rule_id, regex, titulo, severidad, descripcion)
_SINK_PATTERNS = (
    (
        "eval",
        re.compile(r"(?<![\w.])eval\s*\("),
        "Uso de eval()",
        Severity.LOW.value,
        "eval() ejecuta como codigo JavaScript cualquier cadena que reciba. Si algun dato que "
        "llega a este eval() es controlable por el usuario (un parametro de URL, un valor "
        "guardado, la respuesta de otra API), es una inyeccion de codigo del lado del cliente.",
    ),
    (
        "function-constructor",
        re.compile(r"(?<![\w.])new\s+Function\s*\("),
        "Uso del constructor Function()",
        Severity.LOW.value,
        "new Function(...) compila una cadena como codigo JavaScript nuevo, igual que eval() - "
        "el mismo riesgo si la cadena incluye datos controlables por el usuario.",
    ),
    (
        "document-write",
        re.compile(r"document\.write(?:ln)?\s*\("),
        "Uso de document.write()",
        Severity.LOW.value,
        "document.write() inyecta HTML directamente en la pagina sin escapar. Si el contenido "
        "incluye datos controlables por el usuario (ej. un parametro de la URL), es un sink "
        "clasico de XSS basado en DOM.",
    ),
    (
        "inner-html-assignment",
        re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*"),
        "Asignacion a innerHTML/outerHTML",
        Severity.LOW.value,
        "Asignar directamente a .innerHTML/.outerHTML inyecta HTML sin escapar en el DOM. Si el "
        "valor asignado incluye datos controlables por el usuario, es un sink clasico de XSS "
        "basado en DOM (ver tambien hunt-dom para DOM Clobbering relacionado).",
    ),
    (
        "dangerously-set-inner-html",
        re.compile(r"dangerouslySetInnerHTML"),
        "Uso de dangerouslySetInnerHTML (React)",
        Severity.LOW.value,
        "dangerouslySetInnerHTML se salta el escapado automatico de React e inyecta HTML crudo "
        "en el DOM - el mismo riesgo de XSS basado en DOM que .innerHTML si el valor incluye "
        "datos controlables por el usuario.",
    ),
)

_POSTMESSAGE_LISTENER_RE = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]\s*,\s*(?:function\s*\(([^)]*)\)|\(([^)]*)\)\s*=>|async\s*\(([^)]*)\)\s*=>)",
)


def _looks_like_js(url: str, content_type: str) -> bool:
    return "javascript" in content_type.lower() or url.lower().split("?")[0].endswith(".js")


def _has_origin_check_nearby(body: str, start: int, window: int = 400) -> bool:
    snippet = body[start:start + window]
    return ".origin" in snippet


def check_js_dangerous_sinks(
    method: str, url: str, response_headers: dict, response_body: str, transaction_id: int | None
) -> list[Finding]:
    content_type = ""
    for key, value in (response_headers or {}).items():
        if key.lower() == "content-type":
            content_type = value
            break

    if not _looks_like_js(url, content_type):
        return []

    body = response_body or ""
    findings: list[Finding] = []

    _EMPTY_STRING_CLEAR_RE = re.compile(r"""\s*(['"])\s*\1\s*[;,)]""")

    for rule_id, pattern, title, severity, description in _SINK_PATTERNS:
        match = None
        for candidate in pattern.finditer(body):
            if rule_id == "inner-html-assignment" and _EMPTY_STRING_CLEAR_RE.match(body, candidate.end()):
                continue
            match = candidate
            break
        if not match:
            continue
        findings.append(
            Finding(
                rule_id=f"js-sink-{rule_id}",
                title=title,
                category="js-sinks",
                severity=severity,
                confidence=ConfidenceLevel.INFORMATIVE.value,
                url=url, method=method,
                evidence=f"Coincidencia: ...{body[max(0, match.start() - 20):match.end() + 20]}...",
                description=description,
                recommendation=(
                    "Confirmar manualmente si algun dato controlable por el usuario llega a este "
                    "sink sin escapar/sanitizar. Si es asi, usar una alternativa segura (textContent, "
                    "DOMPurify, el escapado automatico del framework) en lugar de este patron."
                ),
                transaction_id=transaction_id,
                engine="js",
            )
        )

    for listener_match in _POSTMESSAGE_LISTENER_RE.finditer(body):
        if _has_origin_check_nearby(body, listener_match.start()):
            continue
        findings.append(
            Finding(
                rule_id="js-postmessage-no-origin-check",
                title="Listener de postMessage sin validar event.origin",
                category="js-sinks",
                severity=Severity.MEDIUM.value,
                confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method,
                evidence=f"Coincidencia: ...{body[max(0, listener_match.start() - 20):listener_match.end() + 40]}...",
                description=(
                    "Se encontro un listener de 'message' (postMessage) sin ninguna referencia a "
                    "'.origin' en las ~400 cadenas de codigo siguientes. Si el listener procesa el "
                    "mensaje (ej. ejecuta una accion, actualiza el DOM, guarda datos) sin verificar "
                    "que event.origin sea el esperado, CUALQUIER pagina (incluida una controlada por "
                    "un atacante en un iframe/popup) puede enviarle mensajes."
                ),
                recommendation=(
                    "Validar event.origin contra una lista explicita de origenes esperados ANTES de "
                    "procesar el contenido de event.data."
                ),
                transaction_id=transaction_id,
                engine="js",
            )
        )
        break  # uno solo por archivo alcanza para senalar el patron

    return findings
