"""Deteccion PASIVA de marcadores de objetos serializados (Java, PHP)
viajando en cookies, la URL o cuerpos de respuesta ya capturados - un
indicio fuerte de deserializacion insegura si la aplicacion los
deserializa del lado del servidor sin validar origen/tipo.

No envia ninguna solicitud nueva, y NUNCA intenta explotarlo: fabricar
un gadget chain real (ej. con ysoserial) requeriria conocer las clases
exactas del classpath del objetivo y ejecutaria codigo arbitrario -
muy por fuera de lo que una regla pasiva deberia hacer. El valor de
esta regla es puramente de deteccion: marcar el lugar exacto donde un
analista deberia mirar a mano con una herramienta dedicada.
"""
from __future__ import annotations

import re

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding, PassiveExchange

# base64 de la cabecera magica de Java serialization (0xAC 0xED 0x00 0x05)
# codificada en base64 siempre empieza con "rO0AB" - firma muy especifica,
# practicamente nunca aparece por casualidad en texto legitimo.
_JAVA_SERIALIZED_RE = re.compile(r"\b(rO0AB[A-Za-z0-9+/=]{10,})")

# Formato de serializacion nativo de PHP: O:<len>:"<Clase>": para objetos,
# a:<len>:{ para arrays, s:<len>:"..." para strings dentro de una
# estructura serializada. Se exige que aparezca seguido de una de las
# variantes tipicas para no matchear texto casual con "O:1:" suelto.
_PHP_SERIALIZED_RE = re.compile(r'\b(O:\d+:"[^"]{1,100}":\d+:\{|a:\d+:\{)')


def _find_java_markers(text: str) -> list[str]:
    return [m.group(1)[:40] for m in _JAVA_SERIALIZED_RE.finditer(text or "")]


def _find_php_markers(text: str) -> list[str]:
    return [m.group(1)[:60] for m in _PHP_SERIALIZED_RE.finditer(text or "")]


def _finding(
    exchange: PassiveExchange, rule_id: str, title: str, severity: Severity,
    evidence: str, description: str, recommendation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id, title=title, category="insecure-deserialization",
        severity=severity.value, confidence=ConfidenceLevel.POTENTIAL.value,
        url=exchange.url, method=exchange.method, evidence=evidence,
        description=description, recommendation=recommendation,
        transaction_id=exchange.transaction_id,
        references=["https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"],
    )


def check_insecure_deserialization_markers(exchange: PassiveExchange) -> list[Finding]:
    haystacks = {
        "Cookie (solicitud)": (exchange.request_headers or {}).get("Cookie", ""),
        "Set-Cookie (respuesta)": (exchange.response_headers or {}).get("Set-Cookie", ""),
        "URL": exchange.url or "",
        "cuerpo de la respuesta": exchange.response_body or "",
    }

    findings: list[Finding] = []
    seen_java: set[str] = set()
    seen_php: set[str] = set()

    for location, text in haystacks.items():
        for marker in _find_java_markers(text):
            if marker in seen_java:
                continue
            seen_java.add(marker)
            findings.append(_finding(
                exchange, "java-serialized-object-marker",
                f"Objeto Java serializado detectado en {location}",
                Severity.HIGH,
                evidence=f"Se encontro la firma base64 de un objeto Java serializado en {location}: {marker!r}...",
                description=(
                    "El valor tiene la firma base64 exacta (rO0AB...) de un objeto Java serializado "
                    "(java.io.ObjectOutputStream). Si el servidor deserializa este valor sin validar "
                    "su origen o tipo, es un vector directo a ejecucion remota de codigo via gadget "
                    "chains conocidas (ej. Commons Collections, Spring) - esta herramienta NO intenta "
                    "explotarlo, solo senala donde mirar con una herramienta dedicada (ej. ysoserial)."
                ),
                recommendation=(
                    "Evitar deserializar objetos Java desde entrada no confiable; si es inevitable, "
                    "usar una lista blanca de clases permitidas (ObjectInputFilter) y mantener las "
                    "librerias del classpath actualizadas contra gadget chains conocidas."
                ),
            ))
        for marker in _find_php_markers(text):
            if marker in seen_php:
                continue
            seen_php.add(marker)
            findings.append(_finding(
                exchange, "php-serialized-object-marker",
                f"Datos serializados de PHP detectados en {location}",
                Severity.MEDIUM,
                evidence=f"Se encontro la firma de datos serializados de PHP en {location}: {marker!r}",
                description=(
                    "El valor tiene el formato nativo de serializacion de PHP (serialize()/"
                    "unserialize()). Si el servidor lo deserializa sin validar origen, puede permitir "
                    "inyeccion de objetos PHP (PHP Object Injection), con impacto que depende de los "
                    "metodos magicos (__wakeup, __destruct) disponibles en las clases cargadas."
                ),
                recommendation=(
                    "Usar json_decode()/json_encode() en vez de serialize()/unserialize() para datos "
                    "que crucen el limite de confianza (cookies, parametros); si no es posible, validar "
                    "la firma HMAC del valor antes de deserializarlo."
                ),
            ))

    return findings
