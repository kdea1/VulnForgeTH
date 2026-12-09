"""Reglas de analisis activo: cada una envia solicitudes de prueba NO
destructivas (nunca payloads que escriban, borren o modifiquen datos) y
documenta que evidencia necesita antes de reportar un hallazgo.

Todas las solicitudes pasan por `ActiveScanContext.send()`, que aplica
el chequeo de alcance y el presupuesto de solicitudes - ninguna regla
puede saltarselos.
"""
from __future__ import annotations

import json
import random
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.active.context import ActiveScanContext
from vulnforge.core.scanner.active.injection_points import InjectionPoint, apply_payload
from vulnforge.core.scanner.finding import Finding


def _finding(
    ctx: ActiveScanContext,
    rule_id: str,
    title: str,
    category: str,
    severity: Severity,
    confidence: ConfidenceLevel,
    evidence: str,
    description: str,
    recommendation: str,
    url: str | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity.value,
        confidence=confidence.value,
        url=url or ctx.baseline_url,
        method=ctx.baseline_method,
        evidence=evidence,
        description=description,
        recommendation=recommendation,
        transaction_id=ctx.transaction_id,
        engine="active",
    )


# ----------------------------------------------------------------------
# SQL Injection: error-based + boolean-based, ambas con payloads de solo
# lectura (nunca UNION/DROP/INSERT/UPDATE).
# ----------------------------------------------------------------------
_SQLI_SLEEP_SECONDS = 5
# Un payload por motor de base de datos: la sintaxis de "dormir" no es
# portable entre MySQL/PostgreSQL/SQL Server/SQLite. Igual que en
# Command Injection, nunca se usa nada destructivo.
_SQLI_TIME_BASED_PAYLOAD_TEMPLATES = (
    "' AND SLEEP({s})-- -",
    "'; WAITFOR DELAY '0:0:{s}'-- -",
    "' AND pg_sleep({s})-- -",
)
_SQLI_ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlite3::",
    "org.postgresql.util.psqlexception",
    "ora-00933",
    "ora-01756",
    "pg_query():",
    "mysql_fetch",
    "sqlstate[",
    "sqlexception",
)


def run_sqli_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    baseline_lower = (ctx.baseline_response_body or "").lower()

    for point in points:
        if ctx.budget_exhausted():
            break

        # --- Error-based: una sola comilla suele romper una consulta mal construida.
        url, headers, body = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, point.original_value + "'"
        )
        response = ctx.send(ctx.baseline_method, url, headers, body)
        if response is not None:
            text_lower = response.text.lower()
            hit = next(
                (sig for sig in _SQLI_ERROR_SIGNATURES if sig in text_lower and sig not in baseline_lower),
                None,
            )
            if hit:
                findings.append(
                    _finding(
                        ctx, "sqli-error-based", f"Posible SQL Injection (basado en error) en '{point.name}'",
                        "sql-injection", Severity.HIGH, ConfidenceLevel.HIGH_CONFIDENCE,
                        evidence=f"Al agregar una comilla a '{point.name}' aparecio el indicador de error SQL: {hit!r}.",
                        description=(
                            "La respuesta a un valor con una comilla sin escapar muestra "
                            "un mensaje de error de base de datos que no aparecia en la "
                            "respuesta base, lo que sugiere que el valor se concatena "
                            "directamente en una consulta SQL."
                        ),
                        recommendation="Usar consultas parametrizadas/prepared statements; nunca concatenar entrada del usuario en SQL.",
                        url=url,
                    )
                )
                continue  # ya hay evidencia fuerte para este punto, no sigas con boolean-based

        if ctx.budget_exhausted():
            break

        # --- Boolean-based: comparar "condicion verdadera" vs "condicion falsa".
        url_true, headers_true, body_true = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + "' AND '1'='1",
        )
        resp_true = ctx.send(ctx.baseline_method, url_true, headers_true, body_true)
        if resp_true is None or ctx.budget_exhausted():
            continue

        url_false, headers_false, body_false = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + "' AND '1'='2",
        )
        resp_false = ctx.send(ctx.baseline_method, url_false, headers_false, body_false)
        if resp_false is None:
            continue

        true_like_baseline = (
            resp_true.status_code == ctx.baseline_status
            and len(resp_true.text) == len(ctx.baseline_response_body or "")
        )
        false_differs_from_true = (
            resp_false.status_code != resp_true.status_code
            or len(resp_false.text) != len(resp_true.text)
        )

        if true_like_baseline and false_differs_from_true:
            findings.append(
                _finding(
                    ctx, "sqli-boolean-based", f"Posible SQL Injection (booleana ciega) en '{point.name}'",
                    "sql-injection", Severity.HIGH, ConfidenceLevel.POTENTIAL,
                    evidence=(
                        f"Baseline: {ctx.baseline_status}/{len(ctx.baseline_response_body or '')} bytes. "
                        f"Condicion verdadera ('1'='1'): {resp_true.status_code}/{len(resp_true.text)} bytes. "
                        f"Condicion falsa ('1'='2'): {resp_false.status_code}/{len(resp_false.text)} bytes."
                    ),
                    description=(
                        "La respuesta cambia de forma consistente segun si la condicion "
                        "inyectada es verdadera o falsa, lo que sugiere que el valor "
                        "influye en la logica de una consulta SQL subyacente. Con una "
                        "sola comparacion esto queda como potencial: conviene repetir "
                        "la prueba con otro par verdadero/falso antes de confirmar."
                    ),
                    recommendation="Usar consultas parametrizadas/prepared statements; validar el tipo de dato esperado.",
                    url=url_true,
                )
            )
            continue  # ya hay evidencia para este punto, no sigas con time-based

        if ctx.budget_exhausted():
            break

        # --- Time-based (ciega): para cuando la respuesta es identica
        # sin importar si la condicion es verdadera o falsa (boolean-based
        # no detecta nada diferenciable) y no hay errores SQL visibles.
        for template in _SQLI_TIME_BASED_PAYLOAD_TEMPLATES:
            if ctx.budget_exhausted():
                break
            sleep_payload = point.original_value + template.format(s=_SQLI_SLEEP_SECONDS)
            url_sleep, headers_sleep, body_sleep = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, sleep_payload
            )
            response_sleep = ctx.send(ctx.baseline_method, url_sleep, headers_sleep, body_sleep)
            if response_sleep is None:
                continue

            if ctx.budget_exhausted():
                break
            # Solicitud de control con el valor original (sin payload),
            # enviada en el momento para medir la latencia normal real.
            url_control, headers_control, body_control = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, point.original_value
            )
            response_control = ctx.send(ctx.baseline_method, url_control, headers_control, body_control)
            if response_control is None:
                continue

            delay = response_sleep.elapsed.total_seconds() - response_control.elapsed.total_seconds()
            if delay >= (_SQLI_SLEEP_SECONDS - _TIMING_SLACK_SECONDS):
                findings.append(
                    _finding(
                        ctx, "sqli-time-based", f"Posible SQL Injection (basada en tiempo, ciega) en '{point.name}'",
                        "sql-injection", Severity.HIGH, ConfidenceLevel.HIGH_CONFIDENCE,
                        evidence=(
                            f"Payload {template.format(s=_SQLI_SLEEP_SECONDS)!r}: "
                            f"{response_sleep.elapsed.total_seconds():.1f}s. Control (sin payload): "
                            f"{response_control.elapsed.total_seconds():.1f}s. Diferencia: {delay:.1f}s."
                        ),
                        description=(
                            "La respuesta tardo aproximadamente lo mismo que el retraso inyectado "
                            "(SLEEP/WAITFOR DELAY/pg_sleep) mas que la solicitud de control "
                            "equivalente, lo que sugiere que el valor se interpreta como parte de "
                            "una consulta SQL incluso cuando no hay ninguna diferencia visible en "
                            "el contenido de la respuesta (boolean-based ciega no detecta nada "
                            "aqui). Una sola medicion puede dar falsos positivos por variabilidad "
                            "de red; repetir la prueba para confirmar."
                        ),
                        recommendation="Usar consultas parametrizadas/prepared statements; nunca concatenar entrada del usuario en SQL.",
                        url=url_sleep,
                    )
                )
                break  # ya hay evidencia para este punto

    return findings


# ----------------------------------------------------------------------
# XSS reflejado: un marcador unico con caracteres especiales de HTML; si
# aparece SIN escapar en una respuesta HTML es evidencia FUERTE, pero NO
# prueba de ejecucion (esta regla no abre un navegador) -> HIGH_CONFIDENCE,
# nunca CONFIRMED. Confirmar la ejecucion a mano o con Playwright.
# ----------------------------------------------------------------------
def run_xss_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break
        token = f"vfxss{random.randint(100000, 999999)}"
        payload = f'"><svg onload={token}>'
        url, headers, body = apply_payload(ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload)
        response = ctx.send(ctx.baseline_method, url, headers, body)
        if response is None:
            continue

        content_type = response.headers.get("content-type", "")
        if "html" in content_type.lower() and payload in response.text:
            findings.append(
                _finding(
                    ctx, "reflected-xss", f"Posible XSS reflejado en '{point.name}'",
                    "xss", Severity.HIGH, ConfidenceLevel.HIGH_CONFIDENCE,
                    evidence=f"El payload se reflejo sin escapar en una respuesta HTML: {payload!r}",
                    description=(
                        "El valor inyectado aparece textualmente (sin convertir < > \" a "
                        "entidades HTML) dentro de una respuesta HTML, lo que permitiria "
                        "ejecutar JavaScript arbitrario en el navegador de otro usuario "
                        "que reciba una URL/solicitud con este parametro manipulado. NO se "
                        "verifico la EJECUCION real del JavaScript (esta regla no abre un "
                        "navegador): la reflexion sin escapar es evidencia fuerte, no una "
                        "prueba. Confirmar manualmente que cae en una posicion ejecutable "
                        "del HTML (no dentro de un comentario, un <textarea> o un string de "
                        "<script>) antes de reportarlo como demostrado."
                    ),
                    recommendation="Escapar/codificar toda entrada del usuario antes de insertarla en HTML; considerar una CSP.",
                    url=url,
                )
            )

    return findings


# ----------------------------------------------------------------------
# Manipulacion de ID (heuristica de una sola identidad; NO es una
# confirmacion de IDOR/BOLA real entre usuarios distintos).
# ----------------------------------------------------------------------
_PURE_DIGITS_RE = re.compile(r"^\d+$")


def run_id_manipulation_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break
        if not _PURE_DIGITS_RE.match(point.original_value):
            continue

        original_id = int(point.original_value)
        candidate_id = original_id + 1
        payload = str(candidate_id)

        url, headers, body = apply_payload(ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload)
        response = ctx.send(ctx.baseline_method, url, headers, body)
        if response is None:
            continue

        if response.status_code == 200 and response.status_code == ctx.baseline_status and response.text != (
            ctx.baseline_response_body or ""
        ):
            findings.append(
                _finding(
                    ctx, "id-manipulation-same-identity",
                    f"Recurso accesible con otro valor de '{point.name}' (misma sesion)",
                    "access-control", Severity.MEDIUM, ConfidenceLevel.POTENTIAL,
                    evidence=(
                        f"{point.name}={point.original_value} -> {ctx.baseline_status}; "
                        f"{point.name}={payload} -> {response.status_code}, contenido distinto."
                    ),
                    description=(
                        "Cambiar el identificador devuelve otro recurso con codigo 200 "
                        "usando las MISMAS credenciales de esta solicitud. Esto NO "
                        "confirma un IDOR/BOLA real: solo demuestra que el recurso "
                        "existe y responde. Confirmar una violacion de autorizacion "
                        "requiere repetir esta prueba con las credenciales de una "
                        "segunda identidad que no deberia tener acceso (ver el modulo "
                        "de Autenticacion de una fase posterior)."
                    ),
                    recommendation=(
                        "Repetir esta prueba autenticado como un segundo usuario de prueba "
                        "para confirmar si puede leer/modificar objetos que no le pertenecen."
                    ),
                    url=url,
                )
            )

    return findings


# ----------------------------------------------------------------------
# SSRF: solo se ejecuta cuando el alcance del proyecto permite loopback
# (modo laboratorio), porque la confirmacion requiere que el backend
# contacte un listener local que el propio escaner controla - una forma
# casera del tipico "collaborator" de Burp, sin depender de ningun
# servicio externo.
# ----------------------------------------------------------------------
_URL_PARAM_KEYWORDS = (
    "url", "uri", "link", "redirect", "target", "dest", "callback",
    "webhook", "path", "src", "source", "return", "next", "image", "file",
)


def _looks_like_url_param(point: InjectionPoint) -> bool:
    name_lower = point.name.lower()
    value_lower = point.original_value.lower()
    return (
        any(keyword in name_lower for keyword in _URL_PARAM_KEYWORDS)
        or value_lower.startswith("http://")
        or value_lower.startswith("https://")
    )


class _LocalCollaborator:
    """Servidor HTTP local minimo que solo registra que lo contactaron."""

    def __init__(self):
        self.hits: list[str] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        hits = self.hits

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _record(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            do_GET = _record
            do_POST = _record
            do_HEAD = _record

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        port = self._server.server_address[1]
        return f"http://127.0.0.1:{port}/vulnforge-ssrf-probe"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()


def run_ssrf_checks(
    ctx: ActiveScanContext, points: list[InjectionPoint], loopback_allowed: bool, wait_seconds: float = 2.0
) -> list[Finding]:
    if not loopback_allowed:
        return []

    url_like_points = [p for p in points if _looks_like_url_param(p)]
    if not url_like_points:
        return []

    findings: list[Finding] = []
    collaborator = _LocalCollaborator()
    collaborator.start()
    try:
        for point in url_like_points:
            if ctx.budget_exhausted():
                break
            payload = collaborator.url
            url, headers, body = apply_payload(ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload)
            response = ctx.send(ctx.baseline_method, url, headers, body)
            if response is None:
                continue

            deadline = time.time() + wait_seconds
            while not collaborator.hits and time.time() < deadline:
                time.sleep(0.05)

            if collaborator.hits:
                findings.append(
                    _finding(
                        ctx, "ssrf-confirmed-via-local-collaborator",
                        f"SSRF confirmado: el backend contacto un listener local via '{point.name}'",
                        "ssrf", Severity.CRITICAL, ConfidenceLevel.CONFIRMED,
                        evidence=f"El servidor realizo una solicitud saliente hacia {payload} tras enviar este parametro.",
                        description=(
                            "Se confirmo Server-Side Request Forgery: al pasar la URL de "
                            "un listener local controlado por el escaner como valor de "
                            "este parametro, el backend realizo una solicitud HTTP hacia "
                            "ese listener. Esto solo se prueba en modo laboratorio "
                            "(allow_private_targets), ya que requiere contactar una "
                            "direccion loopback."
                        ),
                        recommendation=(
                            "Validar/restringir estrictamente los destinos permitidos para "
                            "solicitudes salientes originadas por este parametro: lista "
                            "blanca de hosts, bloqueo de rangos privados/loopback/metadata."
                        ),
                        url=url,
                    )
                )
                collaborator.hits.clear()
    finally:
        collaborator.stop()

    return findings


# ----------------------------------------------------------------------
# Path Traversal: secuencias de salida de directorio apuntando a un
# archivo de lectura habitual (solo lectura, nunca escritura/borrado).
# ----------------------------------------------------------------------
_PATH_TRAVERSAL_PAYLOADS = (
    "../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
)

_PATH_TRAVERSAL_SIGNATURES = (
    "root:x:0:0:",
    "root:*:0:0:",
    "[extensions]",
    "for 16-bit app support",
)


def run_path_traversal_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    baseline_lower = (ctx.baseline_response_body or "").lower()

    for point in points:
        if ctx.budget_exhausted():
            break
        for payload in _PATH_TRAVERSAL_PAYLOADS:
            if ctx.budget_exhausted():
                break
            url, headers, body = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload
            )
            response = ctx.send(ctx.baseline_method, url, headers, body)
            if response is None:
                continue
            text_lower = response.text.lower()
            hit = next(
                (sig for sig in _PATH_TRAVERSAL_SIGNATURES if sig in text_lower and sig not in baseline_lower),
                None,
            )
            if hit:
                findings.append(
                    _finding(
                        ctx, "path-traversal", f"Posible Path Traversal en '{point.name}'",
                        "path-traversal", Severity.HIGH, ConfidenceLevel.HIGH_CONFIDENCE,
                        evidence=f"Al enviar '{payload}' aparecio el indicador de archivo de sistema: {hit!r}.",
                        description=(
                            "El valor de este parametro parece usarse para construir una ruta de "
                            "archivo en el servidor sin sanitizar las secuencias de salida de "
                            "directorio ('../'), permitiendo leer archivos fuera del directorio esperado."
                        ),
                        recommendation=(
                            "Validar/normalizar la ruta resultante y compararla contra un directorio "
                            "base permitido (allowlist), nunca confiar en la entrada del usuario para "
                            "construir rutas de archivo directamente."
                        ),
                        url=url,
                    )
                )
                break  # ya hay evidencia fuerte para este punto, no sigas probando otros payloads
    return findings


# ----------------------------------------------------------------------
# Command Injection: deteccion ciega basada en tiempo. Nunca se usa un
# comando destructivo - solo 'sleep'/'timeout', que no modifican nada y
# son la tecnica estandar no intrusiva para esta clase de vulnerabilidad.
# ----------------------------------------------------------------------
_COMMAND_INJECTION_SLEEP_SECONDS = 5
_COMMAND_INJECTION_PAYLOAD_TEMPLATES = (
    "; sleep {s}",
    "| sleep {s}",
    "$(sleep {s})",
)
_TIMING_SLACK_SECONDS = 2.0  # margen para no confundir latencia de red normal con el sleep


def run_command_injection_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []

    for point in points:
        if ctx.budget_exhausted():
            break
        for template in _COMMAND_INJECTION_PAYLOAD_TEMPLATES:
            if ctx.budget_exhausted():
                break
            sleep_payload = point.original_value + template.format(s=_COMMAND_INJECTION_SLEEP_SECONDS)
            url_sleep, headers_sleep, body_sleep = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, sleep_payload
            )
            response_sleep = ctx.send(ctx.baseline_method, url_sleep, headers_sleep, body_sleep)
            if response_sleep is None:
                continue

            if ctx.budget_exhausted():
                break
            # Peticion de control con el mismo valor original (sin payload),
            # enviada en el momento para medir la latencia normal real y no
            # depender de una linea base que pudo quedar vieja/ruidosa.
            url_control, headers_control, body_control = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, point.original_value
            )
            response_control = ctx.send(ctx.baseline_method, url_control, headers_control, body_control)
            if response_control is None:
                continue

            delay = response_sleep.elapsed.total_seconds() - response_control.elapsed.total_seconds()
            if delay >= (_COMMAND_INJECTION_SLEEP_SECONDS - _TIMING_SLACK_SECONDS):
                findings.append(
                    _finding(
                        ctx, "command-injection-time-based", f"Posible Command Injection (basada en tiempo) en '{point.name}'",
                        "command-injection", Severity.CRITICAL, ConfidenceLevel.HIGH_CONFIDENCE,
                        evidence=(
                            f"Payload {template.format(s=_COMMAND_INJECTION_SLEEP_SECONDS)!r}: "
                            f"{response_sleep.elapsed.total_seconds():.1f}s. Control (sin payload): "
                            f"{response_control.elapsed.total_seconds():.1f}s. Diferencia: {delay:.1f}s."
                        ),
                        description=(
                            "La respuesta tardo aproximadamente lo mismo que el 'sleep' inyectado "
                            "mas que la solicitud de control equivalente, lo que sugiere que el valor "
                            "de este parametro se interpreta como parte de un comando del sistema "
                            "operativo. Una sola comparacion de tiempos puede dar falsos positivos "
                            "por variabilidad de red; repetir la prueba para confirmar."
                        ),
                        recommendation=(
                            "Nunca pasar entrada del usuario a una funcion que ejecute comandos del "
                            "sistema; si es imprescindible, usar listas blancas estrictas y APIs que "
                            "no invoquen un shell."
                        ),
                        url=url_sleep,
                    )
                )
                break  # ya hay evidencia para este punto

    return findings


# ----------------------------------------------------------------------
# SSTI (Server-Side Template Injection): una expresion matematica con un
# resultado improbable de aparecer por coincidencia, en varias sintaxis
# de motores de plantillas comunes.
# ----------------------------------------------------------------------
_SSTI_PRODUCT = 7 * 113  # 791: suficientemente especifico para no ser casualidad
# Payloads literales (no plantillas con .format()): distintos motores de
# plantillas usan una sintaxis distinta para evaluar una expresion.
_SSTI_PAYLOADS = ("${7*113}", "{{7*113}}", "#{7*113}", "<%= 7*113 %>")


def run_ssti_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    expected = str(_SSTI_PRODUCT)
    baseline_has_result = expected in (ctx.baseline_response_body or "")
    if baseline_has_result:
        return findings  # el numero ya aparece naturalmente: no se puede usar como evidencia

    for point in points:
        if ctx.budget_exhausted():
            break
        for payload in _SSTI_PAYLOADS:
            if ctx.budget_exhausted():
                break
            url, headers, body = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload
            )
            response = ctx.send(ctx.baseline_method, url, headers, body)
            if response is None:
                continue
            if expected in response.text:
                findings.append(
                    _finding(
                        ctx, "ssti", f"Posible Server-Side Template Injection en '{point.name}'",
                        "ssti", Severity.CRITICAL, ConfidenceLevel.HIGH_CONFIDENCE,
                        evidence=f"El payload {payload!r} se evaluo: aparecio '{expected}' (7*113) en la respuesta.",
                        description=(
                            "El motor de plantillas del servidor parece evaluar expresiones dentro "
                            "del valor de este parametro en vez de tratarlo como texto literal. "
                            "Dependiendo del motor, esto puede escalar a ejecucion remota de codigo."
                        ),
                        recommendation=(
                            "Nunca insertar entrada del usuario directamente en una plantilla sin "
                            "sandboxing; usar el motor de plantillas en modo de solo-datos (sin "
                            "evaluacion de expresiones sobre entrada no confiable)."
                        ),
                        url=url,
                    )
                )
                break  # ya hay evidencia para este punto

    return findings


# ----------------------------------------------------------------------
# XXE (XML External Entity): solo aplica cuando la solicitud base ya
# envia un cuerpo XML. Reemplaza el cuerpo completo (no es una
# sustitucion de parametro) por un documento con una entidad externa que
# apunta a un listener local propio - mismo "collaborator" casero que
# usa SSRF, por lo que tambien requiere modo laboratorio.
# ----------------------------------------------------------------------
def _looks_like_xml(headers: dict, body: str) -> bool:
    content_type = ""
    for key, value in (headers or {}).items():
        if key.lower() == "content-type":
            content_type = value
            break
    return "xml" in content_type.lower() or (body or "").strip().startswith("<")


def _xxe_payload(collaborator_url: str) -> str:
    return (
        '<?xml version="1.0"?>'
        f'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "{collaborator_url}">]>'
        "<foo>&xxe;</foo>"
    )


def run_xxe_checks(
    ctx: ActiveScanContext, loopback_allowed: bool, wait_seconds: float = 2.0
) -> list[Finding]:
    if not loopback_allowed:
        return []
    if not _looks_like_xml(ctx.baseline_headers, ctx.baseline_body):
        return []
    if ctx.budget_exhausted():
        return []

    collaborator = _LocalCollaborator()
    collaborator.start()
    try:
        payload_body = _xxe_payload(collaborator.url)
        headers = dict(ctx.baseline_headers or {})
        headers["Content-Type"] = "application/xml"
        response = ctx.send(ctx.baseline_method, ctx.baseline_url, headers, payload_body)
        if response is None:
            return []

        deadline = time.time() + wait_seconds
        while not collaborator.hits and time.time() < deadline:
            time.sleep(0.05)

        if not collaborator.hits:
            return []

        return [
            _finding(
                ctx, "xxe-confirmed-via-local-collaborator",
                "XXE confirmado: el parser XML resolvio una entidad externa hacia un listener local",
                "xxe", Severity.CRITICAL, ConfidenceLevel.CONFIRMED,
                evidence=f"El servidor realizo una solicitud saliente hacia {collaborator.url} al procesar la entidad externa.",
                description=(
                    "Se envio un documento XML con una entidad externa (SYSTEM) apuntando a un "
                    "listener local controlado por el escaner, y el servidor la resolvio "
                    "(realizo la solicitud saliente). Esto confirma que el parser XML procesa "
                    "entidades externas, lo que puede usarse para leer archivos locales o alcanzar "
                    "servicios internos (SSRF via XXE). Solo se prueba en modo laboratorio."
                ),
                recommendation=(
                    "Deshabilitar la resolucion de entidades externas y DTDs en el parser XML "
                    "(ej. en Java: FEATURE_SECURE_PROCESSING / disallow-doctype-decl; en Python: "
                    "defusedxml en vez de xml.etree directamente)."
                ),
            )
        ]
    finally:
        collaborator.stop()


# ----------------------------------------------------------------------
# XSS almacenado: a diferencia de `run_xss_checks` (que busca el payload
# en la MISMA respuesta a la solicitud que lo envio), esta regla envia un
# marcador unico y despues hace una SEGUNDA solicitud, SEPARADA, a la URL
# base (sin el payload) para ver si lo que se "guardo" ahora se refleja
# sin escapar alli - el patron clasico de "lo mando por un formulario, lo
# veo sin escapar en el perfil/comentario/etc.".
#
# Nota de honestidad: igual que cualquier otra prueba que escriba en un
# campo real (comentarios, perfil, etc.), esto puede dejar el marcador
# guardado de forma persistente en la aplicacion - es inherente a probar
# almacenamiento, no un efecto secundario evitable. El marcador es
# inocuo (nunca ejecuta nada real: usa un nombre de funcion que no existe)
# y queda claramente identificable como prueba de VulnForge.
# ----------------------------------------------------------------------
def run_stored_xss_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break

        token = f"vulnforgeStoredXss{random.randint(100000, 999999)}"
        payload = f'"><svg onload={token}()>'
        url, headers, body = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, point.original_value + payload
        )
        write_response = ctx.send(ctx.baseline_method, url, headers, body)
        if write_response is None:
            continue

        verify_response = ctx.send("GET", ctx.baseline_url, ctx.baseline_headers, "")
        if verify_response is None:
            continue

        content_type = verify_response.headers.get("content-type", "")
        if "html" in content_type.lower() and payload in verify_response.text:
            findings.append(
                _finding(
                    ctx, "stored-xss", f"Posible XSS almacenado via '{point.name}'",
                    "xss", Severity.HIGH, ConfidenceLevel.HIGH_CONFIDENCE,
                    evidence=(
                        f"El payload {payload!r} se envio en '{point.name}' y, en una solicitud "
                        f"GET POSTERIOR Y SEPARADA a {ctx.baseline_url!r} (sin el payload en esa "
                        "solicitud), aparecio sin escapar en la respuesta HTML - es decir, quedo "
                        "almacenado y se sirve a quien visite ese recurso."
                    ),
                    description=(
                        "El valor inyectado persiste en el servidor (base de datos, cache, archivo, "
                        "etc.) y se devuelve sin escapar en una visita posterior e independiente al "
                        "mismo recurso. Esto es mas grave que un XSS reflejado: afecta a cualquier "
                        "usuario que visite el recurso donde quedo almacenado, no solo a quien "
                        "reciba un enlace manipulado."
                    ),
                    recommendation=(
                        "Escapar/codificar la entrada del usuario tanto al guardarla como al "
                        "renderizarla; validar en el servidor (nunca confiar solo en el cliente); "
                        "considerar una Content-Security-Policy."
                    ),
                    url=ctx.baseline_url,
                )
            )

    return findings


# ----------------------------------------------------------------------
# Open Redirect: un parametro que controla un destino de redireccion
# (ej. "redirect_url", "next", "return_to") acepta un host externo
# arbitrario y el servidor responde con un 3xx que apunta ahi. Se usa
# un dominio bajo el TLD reservado .invalid (RFC 2606, nunca resuelve
# de verdad en internet) como marcador, para no apuntar nunca a un
# host de terceros real.
# ----------------------------------------------------------------------
_OPEN_REDIRECT_MARKER_HOST = "vulnforge-redirect-check.invalid"
_OPEN_REDIRECT_PAYLOADS = (
    f"https://{_OPEN_REDIRECT_MARKER_HOST}/",
    f"//{_OPEN_REDIRECT_MARKER_HOST}/",  # protocol-relative
    f"https:/{_OPEN_REDIRECT_MARKER_HOST}/",  # barra simple, bypass comun de validadores con regex floja
    f"/\\{_OPEN_REDIRECT_MARKER_HOST}/",  # backslash: algunos parsers de URL lo tratan como "//"
)


def run_open_redirect_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break
        for payload in _OPEN_REDIRECT_PAYLOADS:
            if ctx.budget_exhausted():
                break
            url, headers, body = apply_payload(
                ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload
            )
            response = ctx.send(ctx.baseline_method, url, headers, body)
            if response is None:
                continue
            location = response.headers.get("location", "")
            if 300 <= response.status_code < 400 and _OPEN_REDIRECT_MARKER_HOST.lower() in location.lower():
                findings.append(
                    _finding(
                        ctx, "open-redirect", f"Open Redirect via '{point.name}'",
                        "open_redirect", Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                        evidence=(
                            f"Con '{point.name}' = {payload!r}, el servidor respondio "
                            f"{response.status_code} con Location: {location!r} - redirige a un "
                            "host completamente externo controlado por el valor del parametro."
                        ),
                        description=(
                            "El servidor redirige al valor de este parametro sin validar que el "
                            "destino pertenezca a un dominio permitido. Se usa habitualmente para "
                            "phishing (un enlace que empieza en el dominio real y legitimo, pero "
                            "termina en un sitio del atacante) o para robar tokens en flujos "
                            "OAuth/SSO que validan el host del redirect_uri de forma incompleta."
                        ),
                        recommendation=(
                            "Validar el destino contra una lista blanca de rutas/dominios permitidos "
                            "(nunca una lista negra), o usar un indice/id interno en vez de una URL "
                            "completa controlada por el usuario."
                        ),
                        url=url,
                    )
                )
                break  # ya se confirmo con este payload; no hace falta probar los demas para el mismo punto

    return findings


# ----------------------------------------------------------------------
# NoSQL Injection: inyeccion de JavaScript en una clausula $where de
# MongoDB via concatenacion de strings - el equivalente NoSQL del
# boolean-based de SQLi de mas arriba. NO cubre inyeccion de
# OPERADORES ($ne/$gt) sobre la ESTRUCTURA del JSON (reemplazar un
# valor por un objeto), que exigiria cambiar el tipo del valor, no solo
# su contenido - queda documentado como limitacion, no simulado.
# ----------------------------------------------------------------------
def run_nosqli_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break

        url_true, headers_true, body_true = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + "' || '1'=='1",
        )
        resp_true = ctx.send(ctx.baseline_method, url_true, headers_true, body_true)
        if resp_true is None or ctx.budget_exhausted():
            continue

        url_false, headers_false, body_false = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + "' || '1'=='2",
        )
        resp_false = ctx.send(ctx.baseline_method, url_false, headers_false, body_false)
        if resp_false is None:
            continue

        true_like_baseline = (
            resp_true.status_code == ctx.baseline_status
            and len(resp_true.text) == len(ctx.baseline_response_body or "")
        )
        false_differs_from_true = (
            resp_false.status_code != resp_true.status_code
            or len(resp_false.text) != len(resp_true.text)
        )

        if true_like_baseline and false_differs_from_true:
            findings.append(
                _finding(
                    ctx, "nosqli-where-boolean", f"Posible NoSQL Injection (booleana, $where) en '{point.name}'",
                    "nosql-injection", Severity.HIGH, ConfidenceLevel.POTENTIAL,
                    evidence=(
                        f"Baseline: {ctx.baseline_status}/{len(ctx.baseline_response_body or '')} bytes. "
                        f"Condicion verdadera (' || '1'=='1): {resp_true.status_code}/{len(resp_true.text)} bytes. "
                        f"Condicion falsa (' || '1'=='2): {resp_false.status_code}/{len(resp_false.text)} bytes."
                    ),
                    description=(
                        "La respuesta cambia de forma consistente segun si la condicion JavaScript "
                        "inyectada es verdadera o falsa, lo que sugiere que el valor se concatena "
                        "dentro de una clausula $where (u otra evaluacion de JS del lado del servidor) "
                        "de una consulta MongoDB. Con una sola comparacion esto queda como potencial."
                    ),
                    recommendation=(
                        "Nunca usar $where ni eval() con entrada del usuario en consultas MongoDB; "
                        "validar y tipar estrictamente los filtros antes de pasarlos al driver."
                    ),
                    url=url_true,
                )
            )
    return findings


# ----------------------------------------------------------------------
# Mass Assignment: agregar campos que normalmente controla el servidor
# (rol, admin, verificado) al cuerpo JSON de una solicitud de escritura
# y ver si el servidor los acepta y los refleja de vuelta tal cual. No
# itera sobre `points`: muta el cuerpo completo, como XXE.
# ----------------------------------------------------------------------
_MASS_ASSIGNMENT_CANDIDATE_FIELDS: dict = {
    "isAdmin": True, "is_admin": True, "admin": True, "role": "admin",
    "verified": True, "email_verified": True,
}


def _get_header_ci(headers: dict, name: str) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return value or ""
    return ""


def run_mass_assignment_checks(ctx: ActiveScanContext) -> list[Finding]:
    if ctx.baseline_method.upper() not in ("POST", "PUT", "PATCH"):
        return []
    if "application/json" not in _get_header_ci(ctx.baseline_headers, "content-type").lower():
        return []
    try:
        data = json.loads(ctx.baseline_body or "{}")
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []

    mutated = dict(data)
    mutated.update(_MASS_ASSIGNMENT_CANDIDATE_FIELDS)

    response = ctx.send(ctx.baseline_method, ctx.baseline_url, ctx.baseline_headers, json.dumps(mutated))
    if response is None or not (200 <= response.status_code < 300):
        return []

    try:
        response_data = response.json()
    except ValueError:
        return []
    if not isinstance(response_data, dict):
        return []

    reflected = [
        key for key, value in _MASS_ASSIGNMENT_CANDIDATE_FIELDS.items()
        if response_data.get(key) == value
    ]
    if not reflected:
        return []

    return [
        _finding(
            ctx, "mass-assignment-reflected", f"Posible Mass Assignment: campo(s) {reflected} aceptados sin autorizacion",
            "mass-assignment", Severity.HIGH, ConfidenceLevel.HIGH_CONFIDENCE,
            evidence=(
                f"Se agregaron los campos {list(_MASS_ASSIGNMENT_CANDIDATE_FIELDS.keys())} al cuerpo "
                f"JSON original; el servidor respondio {response.status_code} y reflejo {reflected} "
                "con el valor EXACTO enviado."
            ),
            description=(
                "El endpoint acepto y devolvio campos que normalmente controla el servidor (rol, "
                "estado de administrador, verificacion), enviados por el cliente sin que deberia "
                "poder asignarlos. Sugiere que el backend mapea el cuerpo completo de la solicitud a "
                "un modelo de datos sin una lista blanca de campos permitidos."
            ),
            recommendation=(
                "Usar una lista blanca explicita de campos permitidos (DTO/serializer) al mapear el "
                "cuerpo de la solicitud a un modelo; nunca asignacion masiva directa."
            ),
            url=ctx.baseline_url,
        )
    ]


# ----------------------------------------------------------------------
# Prototype Pollution: agregar una clave "__proto__" con un marcador
# unico al cuerpo JSON y ver si ese marcador aparece reflejado en la
# respuesta (indicio de que un merge/extend recursivo del lado del
# servidor - tipico de Node.js con lodash.merge o un spread ingenuo-
# fusiono la clave sin proteger "__proto__"/"constructor"/"prototype").
# ----------------------------------------------------------------------
_PROTO_POLLUTION_MARKER = "vulnforgePolluted12345"


def run_prototype_pollution_checks(ctx: ActiveScanContext) -> list[Finding]:
    if ctx.baseline_method.upper() not in ("POST", "PUT", "PATCH"):
        return []
    if "application/json" not in _get_header_ci(ctx.baseline_headers, "content-type").lower():
        return []
    try:
        data = json.loads(ctx.baseline_body or "{}")
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []

    mutated = dict(data)
    mutated["__proto__"] = {"vulnforgePolluted": _PROTO_POLLUTION_MARKER}

    response = ctx.send(ctx.baseline_method, ctx.baseline_url, ctx.baseline_headers, json.dumps(mutated))
    if response is None:
        return []

    if _PROTO_POLLUTION_MARKER in response.text and _PROTO_POLLUTION_MARKER not in (ctx.baseline_response_body or ""):
        return [
            _finding(
                ctx, "prototype-pollution-reflected", "Posible Prototype Pollution (marcador reflejado via __proto__)",
                "prototype-pollution", Severity.HIGH, ConfidenceLevel.POTENTIAL,
                evidence=(
                    f'Se envio "__proto__": {{"vulnforgePolluted": "{_PROTO_POLLUTION_MARKER}"}} en el '
                    "cuerpo y el marcador aparecio en la respuesta, sin estar en la respuesta base."
                ),
                description=(
                    "El marcador enviado dentro de '__proto__' aparecio reflejado en la respuesta, lo "
                    "que sugiere que el backend fusiona el cuerpo de la solicitud sin proteger "
                    "'__proto__'/'constructor.prototype', contaminando el prototipo global de Object. "
                    "El impacto real (DoS, bypass de autorizacion, en casos extremos RCE) depende de "
                    "que mas lea esa propiedad contaminada en el resto de la aplicacion - esto NO esta "
                    "confirmado automaticamente, solo la reflexion del marcador."
                ),
                recommendation=(
                    "Usar Object.create(null) o Map en vez de objetos planos al fusionar entrada del "
                    "usuario; o una libreria de merge que bloquee explicitamente '__proto__'/"
                    "'constructor'/'prototype' como claves."
                ),
                url=ctx.baseline_url,
            )
        ]
    return []


# ----------------------------------------------------------------------
# CRLF Injection / HTTP Response Splitting: si un parametro se usa para
# construir un encabezado de respuesta (ej. un Location armado con un
# valor de query, una cookie que refleja un idioma/tema) sin filtrar
# \r\n, se puede inyectar un encabezado de respuesta COMPLETO nuevo.
# Confirmacion fuerte: el encabezado inyectado aparece de verdad en
# `response.headers` (no solo en el cuerpo), algo que un servidor bien
# hecho nunca produciria a partir de un valor de query.
# ----------------------------------------------------------------------
_CRLF_MARKER_HEADER = "x-vulnforge-crlf-test"


def run_crlf_injection_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break

        payload = point.original_value + "\r\n" + "X-Vulnforge-Crlf-Test: injected"
        url, headers, body = apply_payload(ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point, payload)
        response = ctx.send(ctx.baseline_method, url, headers, body)
        if response is None:
            continue

        if _CRLF_MARKER_HEADER in {k.lower() for k in response.headers.keys()}:
            findings.append(
                _finding(
                    ctx, "crlf-injection", f"CRLF Injection / HTTP Response Splitting en '{point.name}'",
                    "crlf-injection", Severity.HIGH, ConfidenceLevel.CONFIRMED,
                    evidence=(
                        f"Se envio '{point.name}' = {payload!r} (con \\r\\n crudo) y el encabezado de "
                        f"respuesta '{_CRLF_MARKER_HEADER}' aparecio de verdad en la respuesta real - "
                        "el servidor construyo un encabezado de respuesta nuevo a partir de este valor."
                    ),
                    description=(
                        "El valor de este parametro se usa para construir un encabezado de respuesta "
                        "(tipicamente un Location de redireccion o un Set-Cookie) sin filtrar los "
                        "caracteres de salto de linea (CR/LF). Un atacante puede inyectar encabezados "
                        "de respuesta arbitrarios o, en casos mas graves, dividir la respuesta HTTP en "
                        "dos (HTTP Response Splitting), permitiendo cache poisoning o XSS sin pasar por "
                        "los filtros habituales del cuerpo de la respuesta."
                    ),
                    recommendation=(
                        "Nunca insertar entrada del usuario directamente en un encabezado de respuesta; "
                        "quitar o rechazar los caracteres \\r y \\n antes de construir cualquier "
                        "encabezado, o usar la API del framework que ya lo hace (en vez de concatenar "
                        "strings a mano)."
                    ),
                    url=url,
                )
            )
    return findings


# ----------------------------------------------------------------------
# LDAP Injection: boolean-based con sintaxis de filtro LDAP (mismo
# patron que el boolean-based de SQLi/NoSQLi de mas arriba, adaptado a
# la sintaxis de parentesis de un filtro LDAP).
# ----------------------------------------------------------------------
def run_ldap_injection_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break

        url_true, headers_true, body_true = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + ")(|(objectClass=*",
        )
        resp_true = ctx.send(ctx.baseline_method, url_true, headers_true, body_true)
        if resp_true is None or ctx.budget_exhausted():
            continue

        url_false, headers_false, body_false = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + ")(|(objectClass=vulnforgeNoExiste12345",
        )
        resp_false = ctx.send(ctx.baseline_method, url_false, headers_false, body_false)
        if resp_false is None:
            continue

        # Payloads con OR (|): la condicion "siempre-falsa" NO agrega
        # coincidencias extra a lo que ya devolvia el filtro original, asi
        # que deberia parecerse al baseline; la "siempre-verdadera" SI
        # agrega (matchea todo), asi que deberia DIFERIR del baseline/false.
        # Es la logica inversa al AND-based de SQLi/NoSQLi de mas arriba.
        false_like_baseline = (
            resp_false.status_code == ctx.baseline_status
            and len(resp_false.text) == len(ctx.baseline_response_body or "")
        )
        true_differs_from_false = (
            resp_true.status_code != resp_false.status_code
            or len(resp_true.text) != len(resp_false.text)
        )

        if false_like_baseline and true_differs_from_false:
            findings.append(
                _finding(
                    ctx, "ldap-injection-boolean", f"Posible LDAP Injection (booleana) en '{point.name}'",
                    "ldap-injection", Severity.HIGH, ConfidenceLevel.POTENTIAL,
                    evidence=(
                        f"Baseline: {ctx.baseline_status}/{len(ctx.baseline_response_body or '')} bytes. "
                        f"Filtro siempre-verdadero (objectClass=*): {resp_true.status_code}/{len(resp_true.text)} bytes. "
                        f"Filtro siempre-falso (objectClass=inexistente): {resp_false.status_code}/{len(resp_false.text)} bytes."
                    ),
                    description=(
                        "La respuesta cambia de forma consistente segun si el filtro LDAP inyectado es "
                        "siempre-verdadero o siempre-falso, lo que sugiere que el valor se concatena "
                        "directamente en un filtro de busqueda LDAP (ej. una consulta de login o "
                        "directorio) sin escapar los caracteres especiales de sintaxis LDAP."
                    ),
                    recommendation=(
                        "Escapar los caracteres especiales de LDAP (parentesis, asterisco, barra "
                        "invertida, NUL) antes de construir cualquier filtro, o usar una API que "
                        "arme el filtro de forma segura en vez de concatenar strings."
                    ),
                    url=url_true,
                )
            )
    return findings


# ----------------------------------------------------------------------
# XPath Injection: booleana, misma logica AND-based que SQLi/NoSQLi (la
# condicion siempre-verdadera debe parecerse al baseline, la
# siempre-falsa debe diferir), porque el payload usa 'or' para ampliar
# la condicion sobre el MISMO nodo en vez de un filtro OR-based como
# LDAP que agrega resultados nuevos.
# ----------------------------------------------------------------------
def run_xpath_injection_checks(ctx: ActiveScanContext, points: list[InjectionPoint]) -> list[Finding]:
    findings: list[Finding] = []
    for point in points:
        if ctx.budget_exhausted():
            break

        url_true, headers_true, body_true = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + "' or '1'='1",
        )
        resp_true = ctx.send(ctx.baseline_method, url_true, headers_true, body_true)
        if resp_true is None or ctx.budget_exhausted():
            continue

        url_false, headers_false, body_false = apply_payload(
            ctx.baseline_url, ctx.baseline_headers, ctx.baseline_body, point,
            point.original_value + "' or '1'='2",
        )
        resp_false = ctx.send(ctx.baseline_method, url_false, headers_false, body_false)
        if resp_false is None:
            continue

        true_like_baseline = (
            resp_true.status_code == ctx.baseline_status
            and len(resp_true.text) == len(ctx.baseline_response_body or "")
        )
        false_differs_from_true = (
            resp_false.status_code != resp_true.status_code
            or len(resp_false.text) != len(resp_true.text)
        )

        if true_like_baseline and false_differs_from_true:
            findings.append(
                _finding(
                    ctx, "xpath-injection-boolean", f"Posible XPath Injection (booleana) en '{point.name}'",
                    "xpath-injection", Severity.HIGH, ConfidenceLevel.POTENTIAL,
                    evidence=(
                        f"Baseline: {ctx.baseline_status}/{len(ctx.baseline_response_body or '')} bytes. "
                        f"Condicion verdadera (' or '1'='1): {resp_true.status_code}/{len(resp_true.text)} bytes. "
                        f"Condicion falsa (' or '1'='2): {resp_false.status_code}/{len(resp_false.text)} bytes."
                    ),
                    description=(
                        "La respuesta cambia de forma consistente segun si la condicion inyectada "
                        "dentro de una expresion XPath es verdadera o falsa, lo que sugiere que el "
                        "valor se concatena directamente en una consulta XPath (comun en backends que "
                        "autentican o buscan contra un documento XML) sin escapar comillas."
                    ),
                    recommendation=(
                        "Usar XPath parametrizado (XPathExpression con variables, nunca concatenar "
                        "strings) o validar/escapar estrictamente el valor antes de insertarlo en la "
                        "expresion."
                    ),
                    url=url_true,
                )
            )
    return findings


# ----------------------------------------------------------------------
# Host Header Injection: muchas aplicaciones detras de un proxy confian
# en el encabezado Host (o X-Forwarded-Host) para construir URLs
# absolutas (enlaces de reseteo de contrasena, canonical URLs, redirects)
# en vez de usar una configuracion fija del lado del servidor. No itera
# sobre `points`: muta el encabezado Host/X-Forwarded-Host directamente,
# como Mass Assignment/Prototype Pollution.
# ----------------------------------------------------------------------
_HOST_HEADER_MARKER = "vulnforge-host-header-check.invalid"


def run_host_header_injection_checks(ctx: ActiveScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for header_name in ("Host", "X-Forwarded-Host"):
        if ctx.budget_exhausted():
            break

        headers = dict(ctx.baseline_headers or {})
        headers[header_name] = _HOST_HEADER_MARKER
        response = ctx.send(ctx.baseline_method, ctx.baseline_url, headers, ctx.baseline_body)
        if response is None:
            continue

        location = response.headers.get("location", "")
        reflected_in_location = _HOST_HEADER_MARKER in location
        reflected_in_body = (
            _HOST_HEADER_MARKER in response.text
            and _HOST_HEADER_MARKER not in (ctx.baseline_response_body or "")
        )
        if not (reflected_in_location or reflected_in_body):
            continue

        where = f"el encabezado Location ({location!r})" if reflected_in_location else "el cuerpo de la respuesta"
        findings.append(
            _finding(
                ctx, "host-header-injection", f"Host Header Injection via '{header_name}'",
                "host-header-injection", Severity.MEDIUM, ConfidenceLevel.HIGH_CONFIDENCE,
                evidence=(
                    f"Se envio el encabezado '{header_name}: {_HOST_HEADER_MARKER}' y el marcador "
                    f"aparecio reflejado en {where}, sin estar en la respuesta base."
                ),
                description=(
                    "El servidor usa el valor del encabezado Host (o X-Forwarded-Host) para construir "
                    "una URL absoluta en la respuesta, en vez de una configuracion fija del lado del "
                    "servidor. Esto permite, por ejemplo, envenenar un enlace de reseteo de contrasena "
                    "(el usuario recibe un email con un enlace que apunta al dominio del atacante) o "
                    "contaminar una cache intermedia que use el Host como parte de la clave."
                ),
                recommendation=(
                    "Nunca confiar en el encabezado Host/X-Forwarded-Host para construir URLs "
                    "absolutas; usar una lista blanca de hosts permitidos o un valor fijo configurado "
                    "en el servidor."
                ),
                url=ctx.baseline_url,
            )
        )
    return findings


# ----------------------------------------------------------------------
# HTTP Verb Tampering / bypass de autorizacion (OWASP WSTG-ATHZ-03):
# algunos middlewares de autenticacion solo revisan el metodo HTTP
# "oficial" (GET/POST) e ignoran que ciertos frameworks/proxies permiten
# sobreescribir el metodo real via un encabezado, o tratan HEAD distinto
# de GET. Solo tiene sentido probar esto cuando la solicitud base ya
# esta bloqueada (401/403) - si no, no hay nada que "bypasear".
# ----------------------------------------------------------------------
_VERB_OVERRIDE_HEADERS = ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override")


def run_http_verb_tampering_checks(ctx: ActiveScanContext) -> list[Finding]:
    if ctx.baseline_status not in (401, 403):
        return []

    findings: list[Finding] = []

    for header_name in _VERB_OVERRIDE_HEADERS:
        if ctx.budget_exhausted():
            break
        headers = dict(ctx.baseline_headers or {})
        headers[header_name] = ctx.baseline_method
        response = ctx.send("POST", ctx.baseline_url, headers, ctx.baseline_body)
        if response is not None and response.status_code == 200:
            findings.append(
                _finding(
                    ctx, "http-verb-tampering", "Bypass de autorizacion via sobreescritura de metodo HTTP",
                    "http-verb-tampering", Severity.HIGH, ConfidenceLevel.CONFIRMED,
                    evidence=(
                        f"La solicitud original devolvio {ctx.baseline_status}, pero un POST con el "
                        f"encabezado '{header_name}: {ctx.baseline_method}' devolvio 200."
                    ),
                    description=(
                        "El control de acceso bloquea el metodo HTTP original, pero el backend "
                        "acepta que un encabezado de sobreescritura cambie el metodo efectivo "
                        "despues de que el middleware de autorizacion ya decidio permitir la "
                        "solicitud - un bypass clasico de autorizacion."
                    ),
                    recommendation=(
                        "Aplicar el control de autorizacion DESPUES de resolver el metodo HTTP "
                        "efectivo (incluyendo encabezados de override), o deshabilitar el soporte "
                        "de sobreescritura de metodo si no es estrictamente necesario."
                    ),
                    url=ctx.baseline_url,
                )
            )
            break  # un hallazgo alcanza; no hace falta probar los demas encabezados
        if ctx.budget_exhausted():
            break

    if not ctx.budget_exhausted():
        response = ctx.send("HEAD", ctx.baseline_url, ctx.baseline_headers, "")
        if response is not None and response.status_code == 200:
            findings.append(
                _finding(
                    ctx, "http-verb-tampering-head", "Bypass de autorizacion con el metodo HEAD",
                    "http-verb-tampering", Severity.HIGH, ConfidenceLevel.CONFIRMED,
                    evidence=f"La solicitud original ({ctx.baseline_method}) devolvio {ctx.baseline_status}, pero HEAD devolvio 200.",
                    description=(
                        "El control de acceso esta aplicado solo a algunos metodos HTTP (tipicamente "
                        "GET/POST) y no a HEAD, que en muchos frameworks ejecuta la misma logica que "
                        "GET salvo que descarta el cuerpo de la respuesta - un atacante puede usar "
                        "HEAD para confirmar que un recurso protegido existe, o encadenarlo con otra "
                        "tecnica para extraer datos de los encabezados de la respuesta."
                    ),
                    recommendation="Aplicar el mismo control de autorizacion a todos los metodos HTTP, incluido HEAD.",
                    url=ctx.baseline_url,
                )
            )

    return findings


# ----------------------------------------------------------------------
# CORS mal configurado: el caso realmente explotable es cuando el
# servidor refleja un Origin arbitrario (o usa '*') Y ademas permite
# credenciales - eso deja que CUALQUIER sitio lea la respuesta
# autenticada de la victima via fetch()/XHR con 'credentials: include'.
# No itera sobre `points` (muta el encabezado Origin), mismo patron que
# Host Header Injection.
# ----------------------------------------------------------------------
_CORS_ORIGIN_MARKER = "https://vulnforge-cors-check.invalid"


def _cors_allows_credentials(headers: dict) -> bool:
    return _get_header_ci(headers, "access-control-allow-credentials").strip().lower() == "true"


def run_cors_misconfiguration_checks(ctx: ActiveScanContext) -> list[Finding]:
    if ctx.budget_exhausted():
        return []

    findings: list[Finding] = []
    for origin in (_CORS_ORIGIN_MARKER, "null"):
        if ctx.budget_exhausted():
            break

        headers = dict(ctx.baseline_headers or {})
        headers["Origin"] = origin
        response = ctx.send(ctx.baseline_method, ctx.baseline_url, headers, ctx.baseline_body)
        if response is None:
            continue

        response_headers = dict(response.headers)
        allow_origin = _get_header_ci(response_headers, "access-control-allow-origin").strip()
        if not allow_origin:
            continue

        reflects_arbitrary_origin = allow_origin == origin
        wildcard_with_credentials = allow_origin == "*" and _cors_allows_credentials(response_headers)
        if not (reflects_arbitrary_origin or wildcard_with_credentials):
            continue

        allows_credentials = _cors_allows_credentials(response_headers)
        severity = Severity.CRITICAL if (reflects_arbitrary_origin and allows_credentials) else Severity.HIGH
        kind = (
            "refleja el Origin enviado"
            if reflects_arbitrary_origin
            else "usa '*' junto con Access-Control-Allow-Credentials: true"
        )
        findings.append(
            _finding(
                ctx, "cors-misconfiguration", "Configuracion de CORS insegura",
                "cors-misconfiguration", severity, ConfidenceLevel.CONFIRMED,
                evidence=(
                    f"Se envio 'Origin: {origin}' y la respuesta {kind}: "
                    f"Access-Control-Allow-Origin={allow_origin!r}, "
                    f"Access-Control-Allow-Credentials={allows_credentials}."
                ),
                description=(
                    "El servidor acepta cualquier origen (lo refleja tal cual, o usa '*' junto con "
                    "credenciales habilitadas) en lugar de validarlo contra una lista blanca. "
                    + (
                        "Al combinarse con credenciales habilitadas, cualquier sitio malicioso puede "
                        "hacer que el navegador de la victima envie una solicitud autenticada "
                        "(cookies/sesion) y leer la respuesta desde JavaScript - robo de datos "
                        "sensibles sin que la victima note nada."
                        if allows_credentials
                        else "Sin credenciales habilitadas el impacto es menor, pero sigue permitiendo "
                        "que cualquier sitio lea respuestas no autenticadas que podrian contener "
                        "datos que no deberian ser publicos."
                    )
                ),
                recommendation=(
                    "Validar el encabezado Origin contra una lista blanca explicita de dominios "
                    "confiables antes de reflejarlo en Access-Control-Allow-Origin; nunca combinar "
                    "'*' (o un origen reflejado sin validar) con Access-Control-Allow-Credentials: true."
                ),
                url=ctx.baseline_url,
            )
        )
    return findings


# ----------------------------------------------------------------------
# Cache Poisoning / Web Cache Deception: dos tecnicas relacionadas con
# caches COMPARTIDAS (CDN, proxy inverso) que afectan a TODOS los
# usuarios que reciben la version envenenada/cacheada despues, no solo
# a quien envio la solicitud de prueba. No itera sobre `points` (muta
# un encabezado o la ruta completa), mismo patron que Host Header
# Injection/Mass Assignment.
# ----------------------------------------------------------------------
_CACHEABLE_HEADER_MARKERS = ("age", "x-cache", "cf-cache-status", "x-drupal-cache", "x-varnish", "x-cache-hits")


def _looks_cacheable(headers: dict) -> bool:
    cache_control = _get_header_ci(headers, "cache-control").lower()
    if "no-store" in cache_control or "private" in cache_control:
        return False
    if "public" in cache_control or "max-age" in cache_control:
        return True
    return any(_get_header_ci(headers, name) for name in _CACHEABLE_HEADER_MARKERS)


def run_cache_poisoning_checks(ctx: ActiveScanContext) -> list[Finding]:
    findings: list[Finding] = []

    # --- 1) Envenenamiento via un encabezado que NO forma parte de la
    # clave de cache pero SI influye en el contenido servido. ---
    if not ctx.budget_exhausted():
        headers = dict(ctx.baseline_headers or {})
        headers["X-Forwarded-Host"] = _HOST_HEADER_MARKER
        response = ctx.send(ctx.baseline_method, ctx.baseline_url, headers, ctx.baseline_body)
        if response is not None:
            reflected = _HOST_HEADER_MARKER in response.text or _HOST_HEADER_MARKER in response.headers.get("location", "")
            if reflected and _looks_cacheable(dict(response.headers)):
                findings.append(
                    _finding(
                        ctx, "cache-poisoning-unkeyed-header",
                        "Posible Cache Poisoning via encabezado no incluido en la clave de cache",
                        "cache-poisoning", Severity.CRITICAL, ConfidenceLevel.POTENTIAL,
                        evidence=(
                            f"X-Forwarded-Host={_HOST_HEADER_MARKER!r} se reflejo en la respuesta, y la "
                            f"respuesta trae encabezados de cacheable: {dict(response.headers)}."
                        ),
                        description=(
                            "El valor de X-Forwarded-Host influye en el contenido de la respuesta, y esa "
                            "respuesta parece ser cacheable (CDN/proxy inverso). Si ese encabezado no "
                            "forma parte de la clave de cache, un atacante puede envenenar la version "
                            "cacheada que reciben TODOS los usuarios posteriores, no solo quien hizo "
                            "esta solicitud de prueba."
                        ),
                        recommendation=(
                            "Incluir todos los encabezados que influyen en el contenido dentro de la "
                            "clave de cache, o no usarlos para generar la respuesta; validar "
                            "X-Forwarded-Host contra una lista blanca."
                        ),
                        url=ctx.baseline_url,
                    )
                )

    # --- 2) Web Cache Deception: confundir al cache con una extension
    # de archivo estatico falsa agregada al final de una ruta dinamica. ---
    if not ctx.budget_exhausted():
        deceptive_url = ctx.baseline_url.rstrip("/") + "/vulnforge-wcd-test.css"
        response = ctx.send(ctx.baseline_method, deceptive_url, ctx.baseline_headers, ctx.baseline_body)
        if response is not None and response.status_code == 200:
            baseline_body = ctx.baseline_response_body or ""
            similar_content = bool(baseline_body) and (
                baseline_body[:200] in response.text or response.text[:200] in baseline_body
            )
            if similar_content and _looks_cacheable(dict(response.headers)):
                findings.append(
                    _finding(
                        ctx, "web-cache-deception", "Posible Web Cache Deception (ruta con extension estatica falsa)",
                        "cache-poisoning", Severity.HIGH, ConfidenceLevel.POTENTIAL,
                        evidence=(
                            f"GET {deceptive_url} devolvio 200 con contenido similar al original, y "
                            f"encabezados cacheables: {dict(response.headers)}."
                        ),
                        description=(
                            "Agregar una extension de archivo estatico (.css) al final de la ruta no "
                            "produjo un 404: el servidor sigue devolviendo el contenido dinamico "
                            "original, y la respuesta parece cacheable. Un CDN/proxy intermedio podria "
                            "cachear esta URL pensando que es un recurso estatico, exponiendo contenido "
                            "potencialmente sensible (datos de sesion, tokens) a cualquiera que pida la "
                            "misma URL despues."
                        ),
                        recommendation=(
                            "Configurar el enrutador para devolver 404 ante extensiones de archivo no "
                            "reconocidas en rutas dinamicas, y no cachear respuestas que dependan de la "
                            "sesion del usuario basandose solo en la extension de la URL."
                        ),
                        url=deceptive_url,
                    )
                )

    return findings


# ----------------------------------------------------------------------
# Metodo TRACE habilitado (posible Cross-Site Tracing): el servidor
# hace eco de la solicitud recibida en el cuerpo de la respuesta a un
# TRACE, lo que un atacante con XSS podria usar para leer encabezados
# que JavaScript no deberia poder leer directamente (ej. cookies
# HttpOnly, si el navegador no las filtra del eco - mitigacion que no
# todos aplican). Una sola solicitud, no itera sobre `points`.
# ----------------------------------------------------------------------
_TRACE_MARKER_HEADER = "X-Vulnforge-Trace-Test"
_TRACE_MARKER_VALUE = "vulnforge-xst-check-12345"


def run_trace_method_checks(ctx: ActiveScanContext) -> list[Finding]:
    if ctx.budget_exhausted():
        return []

    headers = dict(ctx.baseline_headers or {})
    headers[_TRACE_MARKER_HEADER] = _TRACE_MARKER_VALUE
    response = ctx.send("TRACE", ctx.baseline_url, headers, "")
    if response is None:
        return []

    if response.status_code == 200 and _TRACE_MARKER_VALUE in response.text:
        return [
            _finding(
                ctx, "trace-method-enabled", "Metodo HTTP TRACE habilitado",
                "trace-method", Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                evidence=(
                    f"Una solicitud TRACE con el encabezado '{_TRACE_MARKER_HEADER}: "
                    f"{_TRACE_MARKER_VALUE}' devolvio 200 y el servidor hizo eco de ese "
                    "encabezado en el cuerpo de la respuesta."
                ),
                description=(
                    "El servidor tiene habilitado el metodo TRACE, que hace eco de la "
                    "solicitud HTTP completa en la respuesta. Combinado con un XSS en el "
                    "mismo dominio, esto puede usarse para leer encabezados que JavaScript "
                    "normalmente no podria leer (Cross-Site Tracing)."
                ),
                recommendation="Deshabilitar el metodo TRACE (y TRACK) a nivel de servidor web.",
            )
        ]
    return []


ALL_ACTIVE_RULES = (
    ("sqli", run_sqli_checks),
    ("xss", run_xss_checks),
    ("id_manipulation", run_id_manipulation_checks),
    ("path_traversal", run_path_traversal_checks),
    ("command_injection", run_command_injection_checks),
    ("ssti", run_ssti_checks),
    ("stored_xss", run_stored_xss_checks),
    ("open_redirect", run_open_redirect_checks),
    ("nosqli", run_nosqli_checks),
    ("crlf_injection", run_crlf_injection_checks),
    ("ldap_injection", run_ldap_injection_checks),
)
