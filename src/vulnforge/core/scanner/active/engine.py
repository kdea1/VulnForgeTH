"""Motor de analisis activo: orquesta las reglas de active/rules.py
sobre una transaccion existente, con controles de seguridad obligatorios
(seccion 16/22 de la especificacion).

Reglas de seguridad que impone este motor, no las reglas individuales:
  - Por defecto SOLO se escanean activamente metodos idempotentes
    (GET/HEAD). Escanear POST/PUT/DELETE requiere que el usuario active
    `include_mutating_methods` explicitamente, porque mutar parametros
    de una solicitud que cambia estado podria tener efectos no deseados.
  - Cada solicitud de prueba pasa por `ActiveScanContext.send()`, que
    aplica el chequeo de alcance del proyecto - ninguna regla puede
    saltarselo.
  - `max_requests_per_transaction` limita cuantas solicitudes de prueba
    se envian en total por transaccion analizada, sin importar cuantos
    puntos de inyeccion tenga.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from vulnforge.core.scanner.active.context import ActiveScanContext
from vulnforge.core.scanner.active.injection_points import extract_injection_points
from vulnforge.core.scanner.active.rules import (
    run_cache_poisoning_checks,
    run_command_injection_checks,
    run_cors_misconfiguration_checks,
    run_crlf_injection_checks,
    run_host_header_injection_checks,
    run_http_verb_tampering_checks,
    run_id_manipulation_checks,
    run_ldap_injection_checks,
    run_mass_assignment_checks,
    run_nosqli_checks,
    run_open_redirect_checks,
    run_path_traversal_checks,
    run_prototype_pollution_checks,
    run_sqli_checks,
    run_ssrf_checks,
    run_ssti_checks,
    run_stored_xss_checks,
    run_trace_method_checks,
    run_xpath_injection_checks,
    run_xss_checks,
    run_xxe_checks,
)
from vulnforge.core.scanner.finding import Finding
from vulnforge.core.scanner.smuggling import build_smuggling_findings, detect_request_smuggling
from vulnforge.core.scope_manager import ScopeManager

IDEMPOTENT_METHODS = {"GET", "HEAD"}


@dataclass
class ActiveScanConfig:
    # Subido de 40 a 50: agregar la rama time-based de SQLi (hasta 6
    # solicitudes extra por punto cuando boolean-based no encuentra nada)
    # empezo a dejar sin presupuesto a las reglas que corren mas tarde en
    # el orden (LDAP/XPath/SSRF) en transacciones con un solo punto de
    # inyeccion - confirmado reproduciendo el caso real con un presupuesto
    # ilimitado y buscando el minimo que sigue detectando todo (45).
    max_requests_per_transaction: int = 50
    timeout_seconds: float = 15.0
    include_mutating_methods: bool = False
    enable_sqli: bool = True
    enable_xss: bool = True
    enable_id_manipulation: bool = True
    enable_ssrf: bool = True
    enable_path_traversal: bool = True
    enable_command_injection: bool = True
    enable_ssti: bool = True
    enable_xxe: bool = True
    enable_stored_xss: bool = True
    enable_open_redirect: bool = True
    enable_nosqli: bool = True
    enable_mass_assignment: bool = True
    enable_prototype_pollution: bool = True
    enable_crlf_injection: bool = True
    enable_ldap_injection: bool = True
    enable_xpath_injection: bool = True
    enable_host_header_injection: bool = True
    enable_cache_poisoning: bool = True
    enable_cors_misconfiguration: bool = True
    enable_trace_method: bool = True
    enable_http_verb_tampering: bool = True
    ssrf_wait_seconds: float = 2.0
    xxe_wait_seconds: float = 2.0
    verify_upstream_tls: bool = True
    # HTTP Request Smuggling: apagado por defecto. No es destructivo (ver
    # docstring de scanner.smuggling), pero abre conexiones nuevas contra
    # el objetivo REAL (no localhost, a diferencia de SSRF/XXE) y por eso
    # exige activacion explicita en vez de venir activado por defecto.
    enable_http_smuggling: bool = False
    smuggling_wait_seconds: float = 5.0


class ActiveScanEngine:
    def __init__(self, scope_manager: ScopeManager, config: ActiveScanConfig | None = None):
        self.scope_manager = scope_manager
        self.config = config or ActiveScanConfig()

    def scan_exchange(
        self,
        transaction_id: int | None,
        method: str,
        url: str,
        request_headers: dict,
        request_body: str,
        baseline_status: int | None,
        baseline_response_body: str,
    ) -> list[Finding]:
        if method.upper() not in IDEMPOTENT_METHODS and not self.config.include_mutating_methods:
            return []

        points = extract_injection_points(method, url, request_headers, request_body)
        # OJO: no se corta aqui si `points` esta vacio. XXE no usa puntos de
        # inyeccion (reemplaza el cuerpo XML completo), asi que una
        # solicitud sin parametros de query/form/json detectables igual
        # puede ser relevante para esa regla. Las reglas basadas en puntos
        # (SQLi, XSS, etc.) simplemente no iteran nada si `points` esta
        # vacio, asi que no hace falta un corte temprano para ellas.
        if (
            not points and not self.config.enable_xxe
            and not self.config.enable_mass_assignment and not self.config.enable_prototype_pollution
            and not self.config.enable_host_header_injection and not self.config.enable_cache_poisoning
            and not self.config.enable_cors_misconfiguration and not self.config.enable_trace_method
            and not self.config.enable_http_verb_tampering
        ):
            return []

        with httpx.Client(
            verify=self.config.verify_upstream_tls, follow_redirects=False, timeout=self.config.timeout_seconds
        ) as client:
            ctx = ActiveScanContext(
                client=client,
                scope_manager=self.scope_manager,
                transaction_id=transaction_id,
                baseline_method=method,
                baseline_url=url,
                baseline_headers=request_headers,
                baseline_body=request_body,
                baseline_status=baseline_status,
                baseline_response_body=baseline_response_body,
                max_requests=self.config.max_requests_per_transaction,
            )

            findings: list[Finding] = []
            # Mass Assignment y Prototype Pollution van PRIMERO: cuestan una
            # sola solicitud cada una (no iteran por punto de inyeccion),
            # asi que conviene gastarlas antes que las reglas de abajo, que
            # pueden consumir la mayor parte del presupuesto si hay varios
            # puntos (SQLi/XSS/etc. multiplican su costo por cada uno).
            if self.config.enable_mass_assignment and not ctx.budget_exhausted():
                findings.extend(run_mass_assignment_checks(ctx))
            if self.config.enable_prototype_pollution and not ctx.budget_exhausted():
                findings.extend(run_prototype_pollution_checks(ctx))
            if self.config.enable_host_header_injection and not ctx.budget_exhausted():
                findings.extend(run_host_header_injection_checks(ctx))
            if self.config.enable_http_verb_tampering and not ctx.budget_exhausted():
                findings.extend(run_http_verb_tampering_checks(ctx))
            if self.config.enable_cache_poisoning and not ctx.budget_exhausted():
                findings.extend(run_cache_poisoning_checks(ctx))
            if self.config.enable_cors_misconfiguration and not ctx.budget_exhausted():
                findings.extend(run_cors_misconfiguration_checks(ctx))
            if self.config.enable_trace_method and not ctx.budget_exhausted():
                findings.extend(run_trace_method_checks(ctx))
            if self.config.enable_sqli and not ctx.budget_exhausted():
                findings.extend(run_sqli_checks(ctx, points))
            if self.config.enable_xss and not ctx.budget_exhausted():
                findings.extend(run_xss_checks(ctx, points))
            if self.config.enable_id_manipulation and not ctx.budget_exhausted():
                findings.extend(run_id_manipulation_checks(ctx, points))
            if self.config.enable_path_traversal and not ctx.budget_exhausted():
                findings.extend(run_path_traversal_checks(ctx, points))
            if self.config.enable_command_injection and not ctx.budget_exhausted():
                findings.extend(run_command_injection_checks(ctx, points))
            if self.config.enable_ssti and not ctx.budget_exhausted():
                findings.extend(run_ssti_checks(ctx, points))
            if self.config.enable_stored_xss and not ctx.budget_exhausted():
                findings.extend(run_stored_xss_checks(ctx, points))
            if self.config.enable_open_redirect and not ctx.budget_exhausted():
                findings.extend(run_open_redirect_checks(ctx, points))
            if self.config.enable_nosqli and not ctx.budget_exhausted():
                findings.extend(run_nosqli_checks(ctx, points))
            if self.config.enable_crlf_injection and not ctx.budget_exhausted():
                findings.extend(run_crlf_injection_checks(ctx, points))
            if self.config.enable_ldap_injection and not ctx.budget_exhausted():
                findings.extend(run_ldap_injection_checks(ctx, points))
            if self.config.enable_xpath_injection and not ctx.budget_exhausted():
                findings.extend(run_xpath_injection_checks(ctx, points))

            loopback_allowed = None
            if (self.config.enable_ssrf or self.config.enable_xxe) and not ctx.budget_exhausted():
                loopback_allowed = self.scope_manager.check("http://127.0.0.1:1/").allowed
            if self.config.enable_ssrf and loopback_allowed is not None and not ctx.budget_exhausted():
                findings.extend(run_ssrf_checks(ctx, points, loopback_allowed, self.config.ssrf_wait_seconds))
            if self.config.enable_xxe and loopback_allowed is not None and not ctx.budget_exhausted():
                findings.extend(run_xxe_checks(ctx, loopback_allowed, self.config.xxe_wait_seconds))

            if self.config.enable_http_smuggling and not ctx.budget_exhausted():
                if self.scope_manager.check(url).allowed:
                    # control + CL.TE + TE.CL + hasta 3 variantes de TE.TE (sockets propios,
                    # se corta en la primera que confirme) - 6 en el peor caso.
                    ctx.requests_used += 6
                    smuggling_results = detect_request_smuggling(
                        url, wait_seconds=self.config.smuggling_wait_seconds
                    )
                    findings.extend(build_smuggling_findings(url, smuggling_results))

            return findings
