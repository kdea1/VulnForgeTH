"""Analisis de archivos JavaScript ya descargados: busqueda heuristica de
posibles secretos expuestos (seccion 16: "Analisis de JavaScript y
secretos expuestos").

Es pasivo (no envia nada nuevo) y deliberadamente conservador: "una
cadena con apariencia de clave no necesariamente es una credencial
valida" (cita textual de la especificacion original). Por eso ningun
hallazgo de este modulo se marca como CONFIRMED, y los valores se
truncan/parcialmente ocultan en la evidencia - nunca se intenta usar la
credencial descubierta ni se envia a ningun servicio externo.
"""
from __future__ import annotations

import re

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding

# (nombre, regex, categoria) - patrones de alta precision para minimizar
# falsos positivos; ver limitaciones en el ROADMAP sobre lo que no cubre.
_SECRET_PATTERNS = (
    ("aws-access-key-id", re.compile(r"AKIA[0-9A-Z]{16}"), "Posible AWS Access Key ID"),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "Posible clave de API de Google"),
    ("slack-token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,48}"), "Posible token de Slack"),
    (
        "jwt-like-token",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "Posible JWT embebido en el codigo",
    ),
    (
        "generic-api-key-assignment",
        re.compile(r"""(?:api[_-]?key|apikey)['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-]{16,60})['"]""", re.IGNORECASE),
        "Posible clave de API asignada directamente en el codigo",
    ),
    (
        "private-key-block",
        re.compile(r"-----BEGIN (?:RSA |EC |)PRIVATE KEY-----"),
        "Bloque de clave privada embebido en el codigo",
    ),
)

_SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+\.map)")


def _looks_like_js(url: str, content_type: str) -> bool:
    return "javascript" in content_type.lower() or url.lower().split("?")[0].endswith(".js")


def _truncate_evidence(match: str) -> str:
    if len(match) <= 12:
        return match
    return f"{match[:6]}...{match[-4:]} ({len(match)} caracteres)"


def check_js_secrets(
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
    seen_rule_ids: set[str] = set()

    for rule_id, pattern, title in _SECRET_PATTERNS:
        match = pattern.search(body)
        if not match:
            continue
        if rule_id in seen_rule_ids:
            continue
        seen_rule_ids.add(rule_id)
        matched_text = match.group(1) if match.groups() else match.group(0)
        findings.append(
            Finding(
                rule_id=f"js-secret-{rule_id}",
                title=title,
                category="js-secrets",
                severity=Severity.MEDIUM.value,
                confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method,
                evidence=f"Coincidencia: {_truncate_evidence(matched_text)}",
                description=(
                    "Se encontro una cadena con el formato de un secreto conocido dentro de un "
                    "archivo JavaScript servido al cliente. Esto NO confirma que sea una credencial "
                    "real, activa o explotable - puede ser un valor de prueba, un placeholder, o una "
                    "clave publica/de solo-lectura legitima (ej. algunas claves de Google Maps estan "
                    "pensadas para ser publicas). Requiere revision manual; VulnForgeTH nunca "
                    "intenta usar el valor descubierto."
                ),
                recommendation=(
                    "Confirmar manualmente si el valor es un secreto real y vigente. Si lo es, "
                    "revocarlo de inmediato y mover la credencial al backend (nunca al codigo "
                    "servido al navegador)."
                ),
                transaction_id=transaction_id,
                engine="js",
            )
        )

    map_match = _SOURCE_MAP_RE.search(body)
    if map_match:
        findings.append(
            Finding(
                rule_id="js-sourcemap-reference",
                title="El archivo JS referencia un source map",
                category="js-secrets",
                severity=Severity.INFORMATIONAL.value,
                confidence=ConfidenceLevel.INFORMATIVE.value,
                url=url, method=method,
                evidence=f"sourceMappingURL={map_match.group(1)}",
                description=(
                    "El archivo hace referencia a un .map que, si es accesible publicamente, "
                    "permite reconstruir el codigo fuente original (sin minificar) y revela "
                    "nombres de variables/estructura interna."
                ),
                recommendation="Verificar si el .map referenciado es accesible publicamente; si no es necesario, no servirlo en produccion.",
                transaction_id=transaction_id,
                engine="js",
            )
        )

    return findings
