"""Deteccion de endpoints GraphQL y prueba de introspeccion.

A diferencia de `rest_analyzer.py` (pasivo), esto SI envia solicitudes:
una consulta minima para detectar si el endpoint es GraphQL, y la
consulta de introspeccion estandar (`__schema`), que es de solo lectura
y no modifica nada. Ambas pasan por `ScopeManager.check()` antes de
enviarse, igual que el resto del motor.

Importante (seccion 9 de la especificacion): tener la introspeccion
habilitada **no demuestra, por si solo, una vulnerabilidad** - en
muchas APIs internas o de desarrollo es una decision deliberada. El
hallazgo que se genera es siempre informativo, nunca "confirmado" como
vulnerabilidad.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding
from vulnforge.core.scope_manager import ScopeManager

_DETECT_QUERY = {"query": "{__typename}"}

_INTROSPECTION_QUERY = {
    "query": (
        "query IntrospectionQuery { __schema { "
        "queryType { name } mutationType { name } subscriptionType { name } "
        "types { kind name } } }"
    )
}

# Batching: enviar un ARRAY de operaciones en vez de un unico objeto JSON
# es una extension no estandar que varios servidores GraphQL (Apollo,
# graphql-yoga, etc.) aceptan por defecto. Es la tecnica habitual para
# bypassear rate limiting en mutaciones de login/OTP/reseteo de
# contrasena: si el servidor procesa el array sin limite, un atacante
# prueba cientos de credenciales dentro de UNA sola solicitud HTTP,
# evadiendo cualquier control por-solicitud o por-IP.
_BATCH_SIZE = 3

# Profundidad de queries anidadas sin limite (OWASP API8:2023,
# "Unrestricted Resource Consumption"): una query anidada muy profunda
# puede multiplicar el trabajo del resolver exponencialmente, tumbando
# el servidor con UNA sola solicitud HTTP. Se construye el anidamiento
# sobre el META-esquema de introspeccion (__Type.fields -> __Field.type
# -> __Type.fields -> ...), que es valido en CUALQUIER servidor
# GraphQL con introspeccion habilitada, sin importar el esquema propio
# de la aplicacion - por eso esto solo se prueba cuando la
# introspeccion ya se confirmo habilitada.
_QUERY_DEPTH = 150
_DEPTH_LIMIT_ERROR_MARKERS = ("depth", "complexity", "too complex", "too deep", "exceeds", "nested too")


@dataclass
class GraphQLProbeResult:
    url: str
    is_graphql: bool
    introspection_enabled: bool
    batching_enabled: bool = False
    unbounded_query_depth: bool = False
    type_count: int = 0
    query_type_name: str | None = None
    mutation_type_name: str | None = None
    error: str = ""


def _safe_json(response: httpx.Response) -> dict | None:
    try:
        parsed = response.json()
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _looks_like_graphql_response(body: dict | None) -> bool:
    if not isinstance(body, dict):
        return False
    data = body.get("data")
    if isinstance(data, dict) and "__typename" in data:
        return True
    errors = body.get("errors")
    if isinstance(errors, list) and errors and isinstance(errors[0], dict) and "message" in errors[0]:
        return True
    return False


def _probe_batching(client: httpx.Client, url: str, headers: dict) -> bool:
    try:
        response = client.post(url, json=[_DETECT_QUERY] * _BATCH_SIZE, headers=headers)
    except httpx.HTTPError:
        return False
    try:
        parsed = response.json()
    except ValueError:
        return False
    if not isinstance(parsed, list) or len(parsed) != _BATCH_SIZE:
        return False
    return all(_looks_like_graphql_response(item if isinstance(item, dict) else None) for item in parsed)


def _build_deep_introspection_query(depth: int) -> str:
    selection = "name"
    for _ in range(depth):
        selection = f"fields {{ type {{ {selection} }} }}"
    return f"query {{ __schema {{ queryType {{ {selection} }} }} }}"


def _probe_query_depth(client: httpx.Client, url: str, headers: dict) -> bool:
    """Devuelve True si NO parece haber limite de profundidad (posible
    DoS): el servidor resolvio la query profunda sin rechazarla. False
    si la rechazo explicitamente por profundidad/complejidad, o si la
    respuesta no se puede interpretar (no se reporta un falso positivo
    por una respuesta rara)."""
    deep_query = {"query": _build_deep_introspection_query(_QUERY_DEPTH)}
    try:
        response = client.post(url, json=deep_query, headers=headers)
    except httpx.HTTPError:
        # Tardo tanto que se corto por timeout: consistente con ausencia
        # de limite (el servidor siguio trabajando en vez de rechazarla).
        return True

    body = _safe_json(response)
    if not isinstance(body, dict):
        return False

    errors = body.get("errors")
    if isinstance(errors, list) and errors:
        combined = " ".join(
            str(e.get("message", "")) for e in errors if isinstance(e, dict)
        ).lower()
        if any(marker in combined for marker in _DEPTH_LIMIT_ERROR_MARKERS):
            return False  # rechazo explicito por profundidad/complejidad: SI hay limite

    data = body.get("data")
    if isinstance(data, dict) and data.get("__schema") is not None:
        return True  # resolvio la query de 150 niveles completa, sin quejarse

    return False


def probe_graphql_endpoint(
    url: str, scope_manager: ScopeManager, timeout: float = 10.0, verify_tls: bool = True
) -> GraphQLProbeResult:
    decision = scope_manager.check(url)
    if not decision.allowed:
        return GraphQLProbeResult(
            url=url, is_graphql=False, introspection_enabled=False,
            error=f"Fuera de alcance: {decision.reason}",
        )

    headers = {"Content-Type": "application/json"}
    try:
        with httpx.Client(verify=verify_tls, follow_redirects=False, timeout=timeout) as client:
            detect_response = client.post(url, json=_DETECT_QUERY, headers=headers)
            if not _looks_like_graphql_response(_safe_json(detect_response)):
                return GraphQLProbeResult(url=url, is_graphql=False, introspection_enabled=False)

            batching_enabled = _probe_batching(client, url, headers)

            introspect_response = client.post(url, json=_INTROSPECTION_QUERY, headers=headers)
            introspect_body = _safe_json(introspect_response)
            schema = (introspect_body or {}).get("data", {}).get("__schema") if introspect_body else None
            if not schema:
                return GraphQLProbeResult(
                    url=url, is_graphql=True, introspection_enabled=False, batching_enabled=batching_enabled,
                )

            types = schema.get("types") or []
            unbounded_query_depth = _probe_query_depth(client, url, headers)
            return GraphQLProbeResult(
                url=url, is_graphql=True, introspection_enabled=True, batching_enabled=batching_enabled,
                unbounded_query_depth=unbounded_query_depth, type_count=len(types),
                query_type_name=(schema.get("queryType") or {}).get("name"),
                mutation_type_name=(schema.get("mutationType") or {}).get("name"),
            )
    except httpx.HTTPError as exc:
        return GraphQLProbeResult(url=url, is_graphql=False, introspection_enabled=False, error=str(exc))


def build_graphql_findings(result: GraphQLProbeResult) -> list[Finding]:
    findings: list[Finding] = []

    if result.introspection_enabled:
        findings.append(
            Finding(
                rule_id="graphql-introspection-enabled",
                title="Introspeccion de GraphQL habilitada",
                category="graphql",
                severity=Severity.INFORMATIONAL.value,
                confidence=ConfidenceLevel.INFORMATIVE.value,
                url=result.url,
                method="POST",
                evidence=(
                    f"La consulta de introspeccion estandar devolvio {result.type_count} tipo(s). "
                    f"queryType={result.query_type_name!r} mutationType={result.mutation_type_name!r}."
                ),
                description=(
                    "El endpoint responde a la consulta de introspeccion estandar de "
                    "GraphQL, lo que permite enumerar todo el esquema (tipos, consultas "
                    "y mutaciones disponibles). Esto NO es, por si solo, una "
                    "vulnerabilidad: muchas APIs internas o en desarrollo lo dejan "
                    "habilitado deliberadamente. Es informativo y util para guiar "
                    "pruebas manuales posteriores sobre las mutaciones/consultas "
                    "expuestas."
                ),
                recommendation=(
                    "Si la API es publica y no se espera que terceros exploren el "
                    "esquema completo, considerar deshabilitar la introspeccion en "
                    "produccion."
                ),
                engine="api",
            )
        )

    if result.batching_enabled:
        findings.append(
            Finding(
                rule_id="graphql-batching-enabled",
                title="GraphQL acepta batching de operaciones (array de queries)",
                category="graphql",
                severity=Severity.MEDIUM.value,
                confidence=ConfidenceLevel.POTENTIAL.value,
                url=result.url,
                method="POST",
                evidence=(
                    f"Un array JSON con {_BATCH_SIZE} consultas en una sola solicitud "
                    "devolvio un array con las respuestas correspondientes."
                ),
                description=(
                    "El servidor procesa multiples operaciones GraphQL enviadas juntas "
                    "en un array, dentro de UNA sola solicitud HTTP. Esta es la tecnica "
                    "estandar para bypassear controles de rate limiting/fuerza bruta "
                    "aplicados por solicitud o por IP: si alguna mutacion sensible "
                    "(login, verificacion de OTP, reseteo de contrasena) esta expuesta "
                    "por GraphQL, un atacante puede probar cientos de combinaciones "
                    "dentro de una sola solicitud. Esto es POTENTIAL porque confirma "
                    "que el MECANISMO existe, no que haya una mutacion sensible "
                    "explotable detras - eso requiere revision manual."
                ),
                recommendation=(
                    "Deshabilitar el batching de operaciones si no es necesario, o "
                    "aplicar limites de tasa que cuenten cada operacion del array por "
                    "separado (no la solicitud HTTP completa como una unidad)."
                ),
                engine="api",
            )
        )

    if result.unbounded_query_depth:
        findings.append(
            Finding(
                rule_id="graphql-unbounded-query-depth",
                title="GraphQL sin limite de profundidad de queries anidadas",
                category="graphql",
                severity=Severity.MEDIUM.value,
                confidence=ConfidenceLevel.POTENTIAL.value,
                url=result.url,
                method="POST",
                evidence=(
                    f"Una consulta con {_QUERY_DEPTH} niveles de anidamiento (sobre el propio "
                    "esquema de introspeccion) se resolvio sin que el servidor la rechazara por "
                    "profundidad/complejidad."
                ),
                description=(
                    "El servidor no parece limitar cuan profundamente se puede anidar una "
                    "consulta GraphQL. Una query anidada muy profunda multiplica el trabajo "
                    "del resolver (potencialmente de forma exponencial), lo que permite "
                    "tumbar el servidor (denegacion de servicio) con una sola solicitud HTTP "
                    "bien formada - OWASP API8:2023, 'Unrestricted Resource Consumption'."
                ),
                recommendation=(
                    "Aplicar un limite de profundidad maxima (y/o de complejidad calculada) "
                    "a las consultas GraphQL aceptadas, rechazando las que lo excedan antes "
                    "de ejecutarlas."
                ),
                engine="api",
            )
        )

    return findings
