"""Gestor de proyectos: crear, abrir, cerrar, listar y gestionar alcance.

Un "proyecto abierto" (OpenProject) empaqueta la Database, la sesion activa
y un ScopeManager ya construido, listo para que el cliente HTTP, el futuro
proxy y el crawler lo consulten.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from vulnforge.core.api.auth_enforcement import ObservedRequest, check_declared_auth_not_enforced
from vulnforge.core.api.openapi_importer import OpenApiParseError, parse_openapi
from vulnforge.core.api.rest_analyzer import check_sensitive_json_exposure
from vulnforge.core.chains.engine import AttackChain, find_attack_chains
from vulnforge.core.chains.patterns import DEFAULT_PATTERNS
from vulnforge.core.cve.correlator import correlate_transactions
from vulnforge.core.database import DEFAULT_PROJECTS_DIR, Database, ensure_projects_dir
from vulnforge.core.models import (
    ApiSpec,
    AuthProfile,
    ConfidenceLevel,
    CrawledPage,
    CustomRule as CustomRuleRow,
    Finding as FindingRow,
    FindingCvssScore,
    FindingEvidenceImage,
    FindingStatus,
    HttpTransaction,
    InterceptRuleAction,
    MatchReplaceRule,
    MatchReplaceStage,
    MatchReplaceTarget,
    Project,
    ProxyInterceptRule,
    ScanSnapshot,
    ScopeRule,
    ScopeRuleType,
    Severity,
    WebSocketMessage,
)
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scanner.finding import Finding, PassiveExchange
from vulnforge.core.scanner.passive.engine import run_passive_rules
from vulnforge.core.scope_manager import ScopeManager
from vulnforge.core.triage.noise_suppression import NoiseSuspectGroup, detect_templated_noise

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_\-]+")


def _slugify(name: str) -> str:
    slug = _SAFE_NAME_RE.sub("_", name.strip()) or "project"
    return slug[:80]


@dataclass
class ProjectSummary:
    file_name: str
    display_name: str
    path: Path


class OpenProject:
    """Un proyecto cargado en memoria, con su propia base de datos."""

    def __init__(self, db: Database, project_id: int):
        self.db = db
        self.project_id = project_id

    @property
    def model(self) -> Project:
        with self.db.session() as session:
            proj = session.get(Project, self.project_id)
            if proj is None:
                raise RuntimeError("El proyecto ya no existe en la base de datos.")
            # Cargar relaciones mientras la sesion esta abierta.
            _ = list(proj.scope_rules)
            session.expunge(proj)
            return proj

    def scope_manager(self) -> ScopeManager:
        return ScopeManager.from_project(self.model)

    def set_allow_private_targets(self, allowed: bool) -> None:
        """Activa o desactiva el modo laboratorio (IPs privadas/loopback
        permitidas) de un proyecto YA CREADO. Esto es una decision de
        seguridad explicita: solo debe activarse para laboratorios
        locales autorizados, nunca para auditar un objetivo de terceros.
        """
        with self.db.session() as session:
            proj = session.get(Project, self.project_id)
            if proj is not None:
                proj.allow_private_targets = allowed
                session.commit()

    def add_scope_rule(
        self, host_pattern: str, rule_type: ScopeRuleType = ScopeRuleType.ALLOW,
        path_prefix: str = "", note: str = "",
    ) -> ScopeRule:
        with self.db.session() as session:
            rule = ScopeRule(
                project_id=self.project_id,
                host_pattern=host_pattern,
                rule_type=rule_type,
                path_prefix=path_prefix,
                note=note,
            )
            session.add(rule)
            session.commit()
            session.refresh(rule)
            session.expunge(rule)
            return rule

    def list_scope_rules(self) -> list[ScopeRule]:
        with self.db.session() as session:
            proj = session.get(Project, self.project_id)
            rules = list(proj.scope_rules) if proj else []
            for r in rules:
                session.expunge(r)
            return rules

    def add_intercept_rule(
        self,
        host_pattern: str = "*",
        action: InterceptRuleAction = InterceptRuleAction.IGNORE,
        path_prefix: str = "",
        method: str = "*",
        note: str = "",
    ) -> ProxyInterceptRule:
        with self.db.session() as session:
            rule = ProxyInterceptRule(
                project_id=self.project_id,
                host_pattern=host_pattern,
                action=action,
                path_prefix=path_prefix,
                method=method,
                note=note,
            )
            session.add(rule)
            session.commit()
            session.refresh(rule)
            session.expunge(rule)
            return rule

    def list_intercept_rules(self) -> list[ProxyInterceptRule]:
        with self.db.session() as session:
            proj = session.get(Project, self.project_id)
            rules = list(proj.intercept_rules) if proj else []
            for r in rules:
                session.expunge(r)
            return rules

    def delete_intercept_rule(self, rule_id: int) -> None:
        with self.db.session() as session:
            rule = session.get(ProxyInterceptRule, rule_id)
            if rule is not None:
                session.delete(rule)
                session.commit()

    def add_match_replace_rule(
        self,
        stage: MatchReplaceStage = MatchReplaceStage.REQUEST,
        target: MatchReplaceTarget = MatchReplaceTarget.HEADER,
        match_pattern: str = "",
        replace_with: str = "",
        host_pattern: str = "*",
        note: str = "",
    ) -> MatchReplaceRule:
        with self.db.session() as session:
            rule = MatchReplaceRule(
                project_id=self.project_id,
                stage=stage,
                target=target,
                match_pattern=match_pattern,
                replace_with=replace_with,
                host_pattern=host_pattern,
                note=note,
            )
            session.add(rule)
            session.commit()
            session.refresh(rule)
            session.expunge(rule)
            return rule

    def list_match_replace_rules(self) -> list[MatchReplaceRule]:
        with self.db.session() as session:
            proj = session.get(Project, self.project_id)
            rules = list(proj.match_replace_rules) if proj else []
            for r in rules:
                session.expunge(r)
            return rules

    def delete_match_replace_rule(self, rule_id: int) -> None:
        with self.db.session() as session:
            rule = session.get(MatchReplaceRule, rule_id)
            if rule is not None:
                session.delete(rule)
                session.commit()

    def record_crawled_page(self, **fields) -> CrawledPage:
        with self.db.session() as session:
            page = CrawledPage(project_id=self.project_id, **fields)
            session.add(page)
            session.commit()
            session.refresh(page)
            session.expunge(page)
            return page

    def list_crawled_pages(self) -> list[CrawledPage]:
        with self.db.session() as session:
            rows = (
                session.query(CrawledPage)
                .filter(CrawledPage.project_id == self.project_id)
                .order_by(CrawledPage.id.asc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def clear_crawled_pages(self) -> None:
        with self.db.session() as session:
            session.query(CrawledPage).filter(CrawledPage.project_id == self.project_id).delete()
            session.commit()

    def save_api_spec(self, name: str, raw_content: str, format: str = "json") -> ApiSpec:
        # Validar antes de guardar: nunca persistir una especificacion que
        # no se pueda parsear.
        parse_openapi(raw_content, format_hint=format)
        with self.db.session() as session:
            spec = ApiSpec(project_id=self.project_id, name=name, format=format, raw_content=raw_content)
            session.add(spec)
            session.commit()
            session.refresh(spec)
            session.expunge(spec)
            return spec

    def list_api_specs(self) -> list[ApiSpec]:
        with self.db.session() as session:
            rows = (
                session.query(ApiSpec)
                .filter(ApiSpec.project_id == self.project_id)
                .order_by(ApiSpec.id.desc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def delete_api_spec(self, spec_id: int) -> None:
        with self.db.session() as session:
            spec = session.get(ApiSpec, spec_id)
            if spec is not None and spec.project_id == self.project_id:
                session.delete(spec)
                session.commit()

    def observed_method_url_pairs(self) -> list[tuple[str, str]]:
        """Pares (metodo, url) de todo el historial HTTP, para comparar
        contra una especificacion OpenAPI (ver core.api.coverage).
        """
        return [(tx.method, tx.url) for tx in self.list_transactions(limit=100_000)]

    def scan_history_for_api_findings(self) -> int:
        """Corre los analizadores de API REST (hoy: exposicion de claves
        JSON sensibles) sobre todo el historial HTTP. Reemplaza, por
        transaccion, los hallazgos de motor "api" previos (idempotente).
        """
        total = 0
        for tx in self.list_transactions(limit=100_000):
            findings = check_sensitive_json_exposure(tx.method, tx.url, tx.response_headers, tx.response_body, tx.id)
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, findings, engine="api")
                session.commit()
            total += len(findings)
        return total

    def check_api_auth_enforcement(self, spec_id: int) -> int:
        """API Intelligence: cruza lo que una especificacion OpenAPI ya
        importada DECLARA sobre autenticacion contra el trafico real ya
        guardado (ver core.api.auth_enforcement). No envia ninguna
        solicitud nueva ni reimporta la especificacion. Reemplaza, por
        transaccion, los hallazgos previos del motor "api_auth"
        (idempotente). Devuelve 0 si la especificacion no existe en
        este proyecto.
        """
        with self.db.session() as session:
            spec_row = session.get(ApiSpec, spec_id)
            if spec_row is None or spec_row.project_id != self.project_id:
                return 0
            raw_content, fmt = spec_row.raw_content, spec_row.format

        spec = parse_openapi(raw_content, format_hint=fmt)
        transactions = self.list_transactions(limit=100_000)
        observed = [
            ObservedRequest(tx.method, tx.url, tx.status_code, tx.request_headers or {}, tx.id)
            for tx in transactions
        ]
        findings_by_tx: dict[int, list[Finding]] = {tx.id: [] for tx in transactions}
        for finding in check_declared_auth_not_enforced(spec, observed):
            findings_by_tx[finding.transaction_id].append(finding)

        total = 0
        for tx_id, findings in findings_by_tx.items():
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx_id, findings, engine="api_auth")
                session.commit()
            total += len(findings)
        return total

    def scan_history_for_js_secrets(self) -> int:
        """Corre el analisis client-side completo sobre todo el
        historial HTTP (solo transacciones que parezcan archivos .js):
        secretos expuestos, sinks peligrosos (eval/innerHTML/postMessage
        sin validar origen), correlacion fuente->sink de XSS basado en
        DOM, y librerias con CVEs conocidos por version. Reemplaza, por
        transaccion, los hallazgos de motor "js" previos.
        """
        from vulnforge.core.jsanalysis.js_dom_xss import check_js_dom_xss_flows
        from vulnforge.core.jsanalysis.js_libraries import check_js_vulnerable_libraries
        from vulnforge.core.jsanalysis.js_secrets import check_js_secrets
        from vulnforge.core.jsanalysis.js_sinks import check_js_dangerous_sinks

        total = 0
        for tx in self.list_transactions(limit=100_000):
            findings = [
                *check_js_secrets(tx.method, tx.url, tx.response_headers, tx.response_body, tx.id),
                *check_js_dangerous_sinks(tx.method, tx.url, tx.response_headers, tx.response_body, tx.id),
                *check_js_dom_xss_flows(tx.method, tx.url, tx.response_headers, tx.response_body, tx.id),
                *check_js_vulnerable_libraries(tx.method, tx.url, tx.response_headers, tx.response_body, tx.id),
            ]
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, findings, engine="js")
                session.commit()
            total += len(findings)
        return total

    def add_auth_profile(
        self, name: str, role_label: str, auth_type: str, headers: dict, notes: str = ""
    ) -> AuthProfile:
        with self.db.session() as session:
            profile = AuthProfile(
                project_id=self.project_id, name=name, role_label=role_label,
                auth_type=auth_type, headers=headers, notes=notes,
            )
            session.add(profile)
            session.commit()
            session.refresh(profile)
            session.expunge(profile)
            return profile

    def list_auth_profiles(self) -> list[AuthProfile]:
        with self.db.session() as session:
            rows = (
                session.query(AuthProfile)
                .filter(AuthProfile.project_id == self.project_id)
                .order_by(AuthProfile.id.asc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def delete_auth_profile(self, profile_id: int) -> None:
        with self.db.session() as session:
            profile = session.get(AuthProfile, profile_id)
            if profile is not None and profile.project_id == self.project_id:
                session.delete(profile)
                session.commit()

    def record_standalone_finding(self, finding: Finding) -> None:
        """Guarda un hallazgo que no proviene de re-escanear una
        transaccion existente (ej. una prueba manual de GraphQL contra una
        URL que el analista escribio). No reemplaza nada existente.
        """
        with self.db.session() as session:
            session.add(
                FindingRow(
                    project_id=self.project_id,
                    transaction_id=finding.transaction_id,
                    engine=finding.engine,
                    rule_id=finding.rule_id,
                    title=finding.title,
                    category=finding.category,
                    severity=finding.severity,
                    confidence=finding.confidence,
                    url=finding.url,
                    method=finding.method,
                    evidence=finding.evidence,
                    description=finding.description,
                    recommendation=finding.recommendation,
                )
            )
            session.commit()

    def _replace_findings_for_transaction(
        self, session, transaction_id: int, findings: list[Finding], engine: str
    ) -> None:
        # Re-escanear una transaccion reemplaza sus hallazgos anteriores DE
        # ESE MOTOR (pasivo o activo) en vez de acumularlos, para que cada
        # escaneo sea idempotente sin borrar los hallazgos del otro motor.
        #
        # Security Regression Intelligence: antes de borrar, se guarda que
        # rule_id ya estaban marcados RESOLVED (el analista los reverifico y
        # ya no aparecian) - si alguno de esos mismos rule_id vuelve a
        # aparecer ahora, la fila nueva nace en estado REGRESSED en vez de
        # NEW, para que no se pierda silenciosamente que esto es algo que
        # se dio por corregido y volvio a romperse.
        previously_resolved_rule_ids = {
            row.rule_id
            for row in session.query(FindingRow).filter(
                FindingRow.project_id == self.project_id,
                FindingRow.transaction_id == transaction_id,
                FindingRow.engine == engine,
                # REGRESSED cuenta igual que RESOLVED: si no, una regresion que
                # se re-escanea una SEGUNDA vez (sin que el analista haga nada)
                # perderia su marca y volveria a nacer como NEW en vez de
                # seguir siendo REGRESSED.
                FindingRow.status.in_([FindingStatus.RESOLVED, FindingStatus.REGRESSED]),
            )
        }

        session.query(FindingRow).filter(
            FindingRow.project_id == self.project_id,
            FindingRow.transaction_id == transaction_id,
            FindingRow.engine == engine,
        ).delete()
        for finding in findings:
            is_regression = finding.rule_id in previously_resolved_rule_ids
            session.add(
                FindingRow(
                    project_id=self.project_id,
                    transaction_id=finding.transaction_id,
                    engine=finding.engine,
                    rule_id=finding.rule_id,
                    title=finding.title,
                    category=finding.category,
                    severity=finding.severity,
                    confidence=finding.confidence,
                    url=finding.url,
                    method=finding.method,
                    evidence=finding.evidence,
                    description=finding.description,
                    recommendation=finding.recommendation,
                    status=FindingStatus.REGRESSED if is_regression else FindingStatus.NEW,
                    analyst_notes=(
                        "REGRESION: este hallazgo ya se habia marcado RESUELTO (reverificado sin "
                        "exito) y volvio a aparecer en un escaneo posterior."
                        if is_regression else ""
                    ),
                )
            )

    def scan_transaction_passively(self, transaction_id: int) -> list[Finding]:
        """Ejecuta el escaner pasivo sobre una transaccion y persiste sus
        hallazgos (reemplazando los que ya tuviera de un escaneo previo).
        """
        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return []
            exchange = PassiveExchange(
                transaction_id=tx.id, method=tx.method, url=tx.url,
                request_headers=tx.request_headers, response_headers=tx.response_headers,
                response_body=tx.response_body, status_code=tx.status_code,
            )
            findings = run_passive_rules(exchange)
            self._replace_findings_for_transaction(session, tx.id, findings, engine="passive")
            session.commit()
            return findings

    def add_custom_rule(self, spec) -> CustomRuleRow:
        with self.db.session() as session:
            row = CustomRuleRow(
                project_id=self.project_id, name=spec.name, category=spec.category,
                severity=spec.severity, confidence=spec.confidence, match_type=spec.match_type,
                match_target=spec.match_target, pattern=spec.pattern, description=spec.description,
                recommendation=spec.recommendation, enabled=spec.enabled,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            session.expunge(row)
            return row

    def list_custom_rules(self) -> list[CustomRuleRow]:
        with self.db.session() as session:
            rows = (
                session.query(CustomRuleRow)
                .filter(CustomRuleRow.project_id == self.project_id)
                .order_by(CustomRuleRow.id.asc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def delete_custom_rule(self, rule_id: int) -> None:
        with self.db.session() as session:
            row = session.get(CustomRuleRow, rule_id)
            if row is not None and row.project_id == self.project_id:
                session.delete(row)
                session.commit()

    def set_custom_rule_enabled(self, rule_id: int, enabled: bool) -> None:
        with self.db.session() as session:
            row = session.get(CustomRuleRow, rule_id)
            if row is not None and row.project_id == self.project_id:
                row.enabled = enabled
                session.commit()

    def _custom_rule_specs(self) -> list:
        from vulnforge.core.extensions.rule_spec import CustomRuleSpec

        return [
            CustomRuleSpec(
                name=r.name, category=r.category, severity=r.severity.value,
                confidence=r.confidence.value, match_type=r.match_type, match_target=r.match_target,
                pattern=r.pattern, description=r.description, recommendation=r.recommendation,
                enabled=r.enabled,
            )
            for r in self.list_custom_rules()
        ]

    def scan_transaction_custom_rules(self, transaction_id: int) -> list[Finding]:
        """Ejecuta las reglas personalizadas habilitadas sobre una
        transaccion. Independiente del escaner pasivo integrado (motor
        'custom' propio), para que activar/desactivar una regla
        personalizada no afecte a los hallazgos del motor pasivo.
        """
        from vulnforge.core.extensions.engine import run_custom_rules

        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return []
            exchange = PassiveExchange(
                transaction_id=tx.id, method=tx.method, url=tx.url,
                request_headers=tx.request_headers, response_headers=tx.response_headers,
                response_body=tx.response_body, status_code=tx.status_code,
                request_body=tx.request_body,
            )
            findings = run_custom_rules(exchange, self._custom_rule_specs())
            self._replace_findings_for_transaction(session, tx.id, findings, engine="custom")
            session.commit()
            return findings

    def scan_history_custom_rules(self) -> int:
        total = 0
        for tx in self.list_transactions(limit=100_000):
            total += len(self.scan_transaction_custom_rules(tx.id))
        return total

    def scan_history_passively(self) -> tuple[int, list[str]]:
        """Ejecuta el escaner pasivo sobre todo el historial HTTP del
        proyecto. Devuelve (total de hallazgos guardados, lista de
        avisos) - una excepcion inesperada en UNA transaccion (ej. datos
        corruptos) nunca tumba el resto del lote, solo se omite esa y se
        sigue con las demas (mismo criterio ya usado en
        `scan_history_for_cve_correlation`).
        """
        total = 0
        errors: list[str] = []
        for tx in self.list_transactions(limit=100_000):
            try:
                total += len(self.scan_transaction_passively(tx.id))
            except Exception as exc:  # pragma: no cover - defensa contra datos inesperados
                errors.append(f"Transaccion #{tx.id} ({tx.method} {tx.url}): {exc}")
        return total, errors

    def scan_history_for_cve_correlation(self) -> tuple[int, list[str]]:
        """Correlaciona los banners de tecnologia (Server/X-Powered-By)
        de todo el historial con CVEs conocidos en el NVD publico (ver
        core.cve.correlator). Devuelve (total de hallazgos guardados,
        lista de errores de consulta a NVD - nunca se tumba el escaneo
        completo por una consulta que fallo, solo se omite esa).
        """
        transactions = self.list_transactions(limit=100_000)
        results_by_tx, errors = correlate_transactions(transactions)
        total = 0
        with self.db.session() as session:
            for tx_id, findings in results_by_tx.items():
                self._replace_findings_for_transaction(session, tx_id, findings, engine="cve_correlation")
                total += len(findings)
            session.commit()
        return total, errors

    def scan_transaction_actively(
        self, transaction_id: int, config: ActiveScanConfig | None = None
    ) -> list[Finding]:
        """Ejecuta el escaner activo (envia solicitudes de prueba reales,
        siempre dentro del alcance del proyecto) sobre una transaccion y
        persiste sus hallazgos (reemplazando los de un escaneo activo
        previo sobre la misma transaccion).
        """
        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return []
            method, url = tx.method, tx.url
            request_headers, request_body = tx.request_headers, tx.request_body
            baseline_status, baseline_body = tx.status_code, tx.response_body

        # El envio de solicitudes de red se hace FUERA de la sesion de base
        # de datos abierta (puede tardar varios segundos).
        engine = ActiveScanEngine(self.scope_manager(), config)
        findings = engine.scan_exchange(
            transaction_id=tx.id, method=method, url=url, request_headers=request_headers,
            request_body=request_body, baseline_status=baseline_status, baseline_response_body=baseline_body,
        )

        with self.db.session() as session:
            self._replace_findings_for_transaction(session, tx.id, findings, engine="active")
            session.commit()
        return findings

    def scan_history_actively(
        self,
        config: ActiveScanConfig | None = None,
        session_check_url: str | None = None,
        session_check_headers: dict | None = None,
        session_check_every: int = 20,
    ) -> tuple[int, list[str]]:
        """Ejecuta el escaner activo sobre todo el historial HTTP del
        proyecto. Devuelve (total de hallazgos guardados, lista de
        avisos) - una excepcion inesperada en UNA transaccion nunca tumba
        el resto del lote (un escaneo activo real puede tardar minutos
        sobre cientos de transacciones; perder todo por una sola URL mal
        formada seria carisimo). Los errores de red normales (timeout,
        conexion rechazada) ya los maneja `ActiveScanContext.send()` sin
        lanzar excepcion - esto cubre lo verdaderamente inesperado.

        Si se pasa `session_check_url` (tipicamente la URL de prueba ya
        configurada en el panel Autenticacion, con los encabezados de un
        AuthProfile), se reverifica la sesion cada `session_check_every`
        transacciones con `check_session_still_valid`. Un escaneo activo
        real puede tardar minutos sobre cientos de transacciones: si el
        token/cookie expira a mitad de camino, todo lo que sigue se
        prueba a ciegas contra una app deslogueada (puro ruido, o peor,
        falsos negativos silenciosos). Si la sesion parece expirada, el
        lote se corta ahi mismo y se reporta en `errors` - no tiene
        sentido seguir enviando cientos de solicitudes de prueba mas.
        """
        total = 0
        errors: list[str] = []
        transactions = self.list_transactions(limit=100_000)
        for index, tx in enumerate(transactions, start=1):
            try:
                total += len(self.scan_transaction_actively(tx.id, config))
            except Exception as exc:  # pragma: no cover - defensa contra datos inesperados
                errors.append(f"Transaccion #{tx.id} ({tx.method} {tx.url}): {exc}")

            if session_check_url and index % session_check_every == 0:
                from vulnforge.core.auth.session_check import check_session_still_valid

                result = check_session_still_valid(
                    session_check_url, session_check_headers or {}, self.scope_manager()
                )
                if result.likely_expired:
                    errors.append(
                        f"Sesion parece haber expirado despues de la transaccion #{index}/"
                        f"{len(transactions)} (verificado contra {session_check_url}: "
                        f"status {result.status_code}) - escaneo activo detenido, el resto del "
                        "historial no se proceso para no generar resultados sin sentido contra "
                        "una sesion muerta."
                    )
                    break

        return total, errors

    def run_race_condition_probe(
        self, transaction_id: int, concurrency: int = 20, confirm_mutating: bool = False,
    ):
        """Dispara la misma solicitud `concurrency` veces en paralelo
        (ver core.scanner.race_condition) para buscar ventanas de
        condicion de carrera en logica de negocio. A diferencia del
        escaner activo, esto NUNCA muta parametros: repite la solicitud
        EXACTA, por lo que un metodo no idempotente (POST/PUT/DELETE)
        puede crear efectos reales duplicados a proposito (eso es
        literalmente lo que se esta probando) - por eso exige
        `confirm_mutating=True` explicito para esos metodos, igual que
        el escaner activo exige `include_mutating_methods`.
        """
        from vulnforge.core.scanner.race_condition import RaceConditionResult, probe_race_condition

        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return None
            method, url = tx.method, tx.url
            headers, body = dict(tx.request_headers or {}), tx.request_body or ""

        if method.upper() not in ("GET", "HEAD") and not confirm_mutating:
            return RaceConditionResult(
                attempts=[], distinct_success_bodies=0, success_count=0, suspected_race_condition=False,
                note=(
                    f"El metodo {method} no es idempotente: repetirlo {concurrency} veces en paralelo "
                    "puede crear efectos reales duplicados (ordenes, cargos, cupones canjeados, etc.). "
                    "Confirma explicitamente (confirm_mutating) antes de correrlo."
                ),
            )

        result = probe_race_condition(self.scope_manager(), method, url, headers, body, concurrency=concurrency)

        if result.suspected_race_condition:
            finding = Finding(
                rule_id="race-condition-suspected",
                title="Posible condicion de carrera (multiples respuestas 2xx equivalentes)",
                category="race_condition", severity=Severity.HIGH.value, confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method, evidence=result.note,
                description=(
                    "Se enviaron varias copias EXACTAS de la misma solicitud en paralelo (sincronizadas "
                    "con una barrera) y mas de una devolvio una respuesta 2xx con contenido equivalente. "
                    "Si esta operacion esta pensada para tener exito una sola vez (canjear un cupon, "
                    "retirar saldo, usar un codigo de un solo uso), esto sugiere que la verificacion y "
                    "la actualizacion del estado no son atomicas en el backend."
                ),
                recommendation=(
                    "Aplicar una transaccion atomica o un bloqueo (optimista o pesimista) alrededor de "
                    "la verificacion+actualizacion del estado, o una clave de idempotencia por solicitud."
                ),
                transaction_id=tx.id,
                engine="race_condition",
            )
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, [finding], engine="race_condition")
                session.commit()

        return result

    def run_rate_limit_probe(
        self, transaction_id: int, attempts: int = 15, confirm_mutating: bool = False,
    ):
        """Dispara la misma solicitud `attempts` veces SEGUIDAS (ver
        core.scanner.rate_limit) para buscar ausencia de proteccion
        anti-fuerza-bruta en un endpoint sensible (tipicamente login,
        verificacion de OTP, reseteo de contrasena). Igual que
        `run_race_condition_probe`, repite la solicitud EXACTA, asi que
        exige `confirm_mutating=True` explicito para metodos no
        idempotentes - repetir un login real 15 veces puede disparar un
        bloqueo de cuenta real, que es justamente lo que se esta
        probando, pero debe ser una decision consciente del analista.
        """
        from vulnforge.core.scanner.rate_limit import BruteForceProbeResult, probe_rate_limiting

        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return None
            method, url = tx.method, tx.url
            headers, body = dict(tx.request_headers or {}), tx.request_body or ""

        if method.upper() not in ("GET", "HEAD") and not confirm_mutating:
            return BruteForceProbeResult(
                attempts=[], throttle_detected=False,
                note=(
                    f"El metodo {method} no es idempotente: repetirlo {attempts} veces puede disparar "
                    "un bloqueo de cuenta real u otro efecto no deseado. Confirma explicitamente "
                    "(confirm_mutating) antes de correrlo."
                ),
            )

        result = probe_rate_limiting(self.scope_manager(), method, url, headers, body, attempts=attempts)

        if result.attempts and not result.throttle_detected:
            if result.soft_block_suspected:
                # El tiempo de respuesta crecio de forma sostenida: probablemente
                # SI hay alguna proteccion (disfrazada), asi que no tiene sentido
                # afirmar "ausencia de rate limiting" - es el hallazgo opuesto.
                finding = Finding(
                    rule_id="rate-limit-soft-block-suspected",
                    title="Posible soft-block por latencia creciente (rate limiting disfrazado)",
                    category="rate_limiting", severity=Severity.LOW.value, confidence=ConfidenceLevel.POTENTIAL.value,
                    url=url, method=method, evidence=result.note,
                    description=(
                        "El tiempo de respuesta crecio de forma sostenida a lo largo de los intentos "
                        "consecutivos, sin ningun codigo/mensaje explicito de bloqueo. Esto sugiere que "
                        "el servidor SI tiene alguna forma de limitacion (deliberadamente invisible para "
                        "no revelarle al atacante que fue detectado), no que carezca de proteccion."
                    ),
                    recommendation=(
                        "Informativo: no hace falta accion si esto es una decision deliberada de diseno. "
                        "Si no lo es, considerar una senal mas explicita (429) para no confundir a "
                        "clientes legitimos con una degradacion de rendimiento real."
                    ),
                    transaction_id=tx.id,
                    engine="rate_limit",
                )
            else:
                finding = Finding(
                    rule_id="missing-rate-limiting",
                    title="Posible ausencia de rate limiting / proteccion anti-fuerza-bruta",
                    category="rate_limiting", severity=Severity.MEDIUM.value, confidence=ConfidenceLevel.POTENTIAL.value,
                    url=url, method=method, evidence=result.note,
                    description=(
                        "Se enviaron varias copias de la misma solicitud en secuencia y ninguna mostro una "
                        "senal visible de limitacion (codigo 429, mensaje de bloqueo o CAPTCHA). Si este "
                        "endpoint maneja autenticacion u otra operacion sensible, esto facilita ataques de "
                        "fuerza bruta (probar muchas contrasenas/codigos OTP sin restriccion)."
                    ),
                    recommendation=(
                        "Aplicar un limite de intentos por cuenta/IP con bloqueo temporal o CAPTCHA "
                        "progresivo, especialmente en login, verificacion de OTP y reseteo de contrasena."
                    ),
                    transaction_id=tx.id,
                    engine="rate_limit",
                )
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, [finding], engine="rate_limit")
                session.commit()

        return result

    def run_session_fixation_probe(self, transaction_id: int, confirm_mutating: bool = False):
        """Reenvia la solicitud de autenticacion EXACTA capturada (ver
        core.scanner.session_fixation) y compara el identificador de
        sesion antes/despues. Igual que `run_rate_limit_probe`, un login
        real normalmente es POST, asi que exige `confirm_mutating=True`
        explicito."""
        from vulnforge.core.scanner.session_fixation import SessionFixationResult, probe_session_fixation

        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return None
            method, url = tx.method, tx.url
            headers, body = dict(tx.request_headers or {}), tx.request_body or ""

        if method.upper() not in ("GET", "HEAD") and not confirm_mutating:
            return SessionFixationResult(
                ran=False, session_cookie_name=None, pre_auth_value=None, post_auth_value=None,
                session_fixation_suspected=False,
                note=(
                    f"El metodo {method} no es idempotente: reenviarlo puede crear un efecto real "
                    "(ej. un segundo login). Confirma explicitamente (confirm_mutating) antes de correrlo."
                ),
            )

        result = probe_session_fixation(self.scope_manager(), method, url, headers, body)

        if result.ran and result.session_fixation_suspected:
            finding = Finding(
                rule_id="session-fixation-suspected",
                title=f"Posible Session Fixation (cookie '{result.session_cookie_name}' no renovada)",
                category="session_fixation", severity=Severity.HIGH.value, confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method, evidence=result.note,
                description=(
                    "El identificador de sesion que el cliente ya tenia antes de esta solicitud sigue "
                    "siendo valido despues de ella (el servidor no emitio uno nuevo). Si esta solicitud "
                    "autentica al usuario, un atacante que haya fijado ese identificador en la victima "
                    "de antemano (ej. un enlace con el ID de sesion embebido) obtendria una sesion "
                    "autenticada sin robar ninguna credencial."
                ),
                recommendation=(
                    "Emitir siempre un identificador de sesion NUEVO al autenticar (y al elevar "
                    "privilegios), invalidando el anterior."
                ),
                transaction_id=tx.id,
                engine="session_fixation",
            )
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, [finding], engine="session_fixation")
                session.commit()

        return result

    def run_jwt_alg_confusion_probe(
        self, transaction_id: int, public_key_pem: str, confirm_mutating: bool = False,
    ):
        """Prueba JWT Algorithm Confusion RS256->HS256 (ver
        core.scanner.jwt_alg_confusion) sobre una transaccion ya
        capturada: busca un JWT firmado con RSA en sus encabezados/cuerpo,
        lo reforja con alg=HS256 firmado con la clave publica provista, y
        reenvia la solicitud EXACTA con ese token. Igual que
        `run_session_fixation_probe`, exige `confirm_mutating=True`
        explicito para metodos no idempotentes."""
        from vulnforge.core.scanner.jwt_alg_confusion import JwtAlgConfusionResult, probe_jwt_alg_confusion
        from vulnforge.core.scanner.jwt_analysis import find_jwt_candidates

        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return None
            method, url = tx.method, tx.url
            headers, body = dict(tx.request_headers or {}), tx.request_body or ""

        if method.upper() not in ("GET", "HEAD") and not confirm_mutating:
            return JwtAlgConfusionResult(
                ran=False,
                note=(
                    f"El metodo {method} no es idempotente: reenviarlo puede crear un efecto real. "
                    "Confirma explicitamente (confirm_mutating) antes de correrlo."
                ),
            )

        candidates: list[str] = []
        for haystack in (headers.get("Authorization", ""), headers.get("Cookie", ""), body):
            candidates.extend(find_jwt_candidates(haystack))
        if not candidates:
            return JwtAlgConfusionResult(
                ran=False, note="No se encontro ningun JWT en los encabezados/cuerpo de esta solicitud.",
            )

        result = probe_jwt_alg_confusion(
            self.scope_manager(), method, url, headers, body, candidates[0], public_key_pem.encode("utf-8"),
        )

        if result.ran and result.bypass_likely:
            finding = Finding(
                rule_id="jwt-alg-confusion-rs256-to-hs256",
                title="Posible JWT Algorithm Confusion (RS256 aceptado como HS256)",
                category="jwt", severity=Severity.CRITICAL.value, confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method, evidence=result.note,
                description=(
                    "Se reconstruyo el mismo token con alg=HS256, firmado con HMAC usando la clave "
                    "PUBLICA RSA como secreto, y el servidor acepto la solicitud. Si el validador no "
                    "fija explicitamente el algoritmo esperado, un atacante que conozca (publicamente) "
                    "la clave publica puede forjar tokens arbitrarios sin necesitar la clave privada - "
                    "bypass completo de autenticacion."
                ),
                recommendation=(
                    "Fijar explicitamente el algoritmo esperado al verificar el JWT (nunca leerlo del "
                    "propio token) y usar una libreria que distinga claves de verificacion asimetricas "
                    "de secretos HMAC en tipos separados."
                ),
                transaction_id=tx.id,
                engine="jwt_alg_confusion",
            )
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, [finding], engine="jwt_alg_confusion")
                session.commit()

        return result

    def run_business_logic_probe(self, transaction_id: int, confirm_mutating: bool = False):
        """Busca campos de precio/monto o de cantidad en el cuerpo de
        una solicitud ya capturada y reenvia variantes manipuladas (ver
        core.scanner.business_logic) para ver si el servidor las acepta
        igual (2xx) en vez de rechazarlas. Igual que las otras pruebas
        activas sobre una transaccion, exige `confirm_mutating=True`
        explicito para metodos no idempotentes, porque reenvia la
        solicitud real (ej. puede crear una orden con precio alterado)."""
        from vulnforge.core.scanner.business_logic import BusinessLogicResult, probe_business_logic_tampering

        with self.db.session() as session:
            tx = session.get(HttpTransaction, transaction_id)
            if tx is None or tx.project_id != self.project_id:
                return None
            method, url = tx.method, tx.url
            headers, body = dict(tx.request_headers or {}), tx.request_body or ""

        if method.upper() not in ("GET", "HEAD") and not confirm_mutating:
            return BusinessLogicResult(
                ran=False, content_type=None, candidates_found=0,
                note=(
                    f"El metodo {method} no es idempotente: reenviarlo con valores manipulados puede "
                    "crear efectos reales (ej. una orden con precio alterado). Confirma explicitamente "
                    "(confirm_mutating) antes de correrlo."
                ),
            )

        result = probe_business_logic_tampering(self.scope_manager(), method, url, headers, body)

        if result.ran:
            findings: list[Finding] = []
            if result.suspected_issues:
                fields_desc = ", ".join(sorted({a.field_path for a in result.suspected_issues}))
                evidence_lines = "\n".join(
                    f"- {a.field_path}: {a.original_value} -> {a.tampered_value} ({a.status_code})"
                    for a in result.suspected_issues
                )
                findings.append(
                    Finding(
                        rule_id="business-logic-parameter-tampering",
                        title="Posible manipulacion de parametros de logica de negocio",
                        category="business-logic", severity=Severity.MEDIUM.value,
                        confidence=ConfidenceLevel.POTENTIAL.value,
                        url=url, method=method, evidence=f"{result.note}\n{evidence_lines}",
                        description=(
                            f"El servidor acepto (2xx) una o mas variantes con un campo de {fields_desc} "
                            "manipulado (precio/monto puesto en 0, negativo o irrisorio, o cantidad "
                            "negativa/cero) en lugar de validarlo o recalcularlo del lado del servidor. "
                            "Confirmar manualmente el impacto real antes de reportar: el total podria "
                            "recalcularse en otro paso posterior."
                        ),
                        recommendation=(
                            "Recalcular siempre los montos y cantidades del lado del servidor a partir de "
                            "datos de confianza (precio de catalogo, stock real), ignorando cualquier valor "
                            "de precio o cantidad que el cliente envie, y validar que las cantidades sean "
                            "positivas."
                        ),
                        transaction_id=tx.id,
                        engine="business_logic",
                    )
                )
            # Siempre se reemplaza, incluso con lista vacia: si una corrida
            # anterior encontro un problema y esta no (porque ya se corrigio
            # del lado del servidor), el hallazgo viejo debe desaparecer en
            # vez de quedar para siempre como "todavia vulnerable".
            with self.db.session() as session:
                self._replace_findings_for_transaction(session, tx.id, findings, engine="business_logic")
                session.commit()

        return result

    def find_attack_chains(self) -> list[AttackChain]:
        """Combina los hallazgos ya guardados (de cualquier motor) que,
        juntos en el MISMO HOST, forman un impacto mayor al que
        cualquiera tendria aislado (ver core.chains). No envia ninguna
        solicitud nueva ni repite ningun escaneo - es puro analisis
        sobre lo que ya esta guardado en Vulnerabilidades.
        """
        return find_attack_chains(self.list_findings(), DEFAULT_PATTERNS)

    def list_findings(self) -> list[FindingRow]:
        with self.db.session() as session:
            rows = (
                session.query(FindingRow)
                .filter(FindingRow.project_id == self.project_id)
                .order_by(FindingRow.id.desc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def set_finding_status(
        self, finding_id: int, status: FindingStatus, notes: str | None = None
    ) -> None:
        """Marca un hallazgo como confirmado/falso positivo/ignorado (el
        Centro de Evidencias de la seccion 13), opcionalmente con una nota
        del analista explicando la decision.
        """
        with self.db.session() as session:
            row = session.get(FindingRow, finding_id)
            if row is None or row.project_id != self.project_id:
                return
            row.status = status
            if notes is not None:
                row.analyst_notes = notes
            session.commit()

    def bulk_set_finding_status(
        self, finding_ids: list[int], status: FindingStatus, notes: str | None = None
    ) -> int:
        """Igual que `set_finding_status` pero para varios hallazgos a la
        vez (ver `detect_noise_suspects`: descartar en bloque un grupo
        entero de ruido repetido en vez de fila por fila). Devuelve
        cuantos hallazgos se actualizaron."""
        if not finding_ids:
            return 0
        with self.db.session() as session:
            rows = (
                session.query(FindingRow)
                .filter(FindingRow.project_id == self.project_id, FindingRow.id.in_(finding_ids))
                .all()
            )
            for row in rows:
                row.status = status
                if notes is not None:
                    row.analyst_notes = notes
            session.commit()
            return len(rows)

    def detect_noise_suspects(self, min_occurrences: int = 5) -> list[NoiseSuspectGroup]:
        """Reduccion de falsos positivos (seccion 13): agrupa hallazgos
        NEW/POTENTIAL (nunca CONFIRMED) que comparten exactamente el
        mismo rule_id + evidencia en muchas URLs distintas - candidatos a
        revisar y descartar en bloque en vez de uno por uno. Ver
        core.triage.noise_suppression.
        """
        return detect_templated_noise(self.list_findings(), min_occurrences=min_occurrences)

    def retest_finding(self, finding_id: int):
        """Reverifica un hallazgo (ver core.retest): reenvia su solicitud y
        actualiza su estado (RESOLVED si ya no aparece, CONFIRMED_BY_ANALYST
        si sigue), agregando una nota con fecha. Devuelve el RetestResult, o
        None si el hallazgo no existe."""
        import datetime as _dt

        from vulnforge.core.retest import GONE, NOT_RETESTABLE, PRESENT, retest_finding

        with self.db.session() as session:
            row = session.get(FindingRow, finding_id)
            if row is None or row.project_id != self.project_id:
                return None
            session.expunge(row)

        result = retest_finding(self, row)
        if result.outcome == NOT_RETESTABLE:
            return result

        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
        note_line = f"[Reverificado {stamp}] {result.detail}"
        new_status = FindingStatus.RESOLVED if result.outcome == GONE else FindingStatus.CONFIRMED_BY_ANALYST
        with self.db.session() as session:
            row = session.get(FindingRow, finding_id)
            if row is None:
                return result
            row.status = new_status
            self._append_note(row, note_line)
            session.commit()
        return result

    @staticmethod
    def _append_note(row: "FindingRow", note_line: str) -> None:
        existing = (row.analyst_notes or "").strip()
        row.analyst_notes = f"{existing}\n{note_line}".strip() if existing else note_line

    def append_finding_note(self, finding_id: int, note_line: str) -> None:
        """Agrega una linea a las notas del analista SIN tocar el estado
        (a diferencia de `set_finding_status`). Usado, por ejemplo, para
        dejar constancia del ticket creado en Jira/GitHub."""
        with self.db.session() as session:
            row = session.get(FindingRow, finding_id)
            if row is None or row.project_id != self.project_id:
                return
            self._append_note(row, note_line)
            session.commit()

    def create_ticket_for_finding(self, finding_id: int, service: str, config: dict):
        """Crea un ticket (GitHub Issue o Jira Issue) para un hallazgo y
        deja constancia en sus notas. `service` es "github" o "jira";
        `config` trae las credenciales/datos de esa integracion (ver
        core.integrations.tickets). Devuelve el TicketResult."""
        import datetime as _dt

        from vulnforge.core.integrations.tickets import create_github_issue, create_jira_issue

        with self.db.session() as session:
            row = session.get(FindingRow, finding_id)
            if row is None or row.project_id != self.project_id:
                return None
            session.expunge(row)

        if service == "github":
            result = create_github_issue(config["repo"], config["token"], row)
        elif service == "jira":
            result = create_jira_issue(
                config["base_url"], config["email"], config["api_token"], config["project_key"], row,
            )
        else:
            raise ValueError(f"Servicio de ticket desconocido: {service}")

        if result.ok:
            stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
            self.append_finding_note(finding_id, f"[Ticket {service} creado {stamp}] {result.url}")
        return result

    def add_evidence_image(self, finding_id: int, image_png: bytes, caption: str = "") -> int | None:
        """Adjunta una captura PNG a un hallazgo. Devuelve el id de la imagen
        o None si el hallazgo no existe/no es de este proyecto."""
        with self.db.session() as session:
            finding = session.get(FindingRow, finding_id)
            if finding is None or finding.project_id != self.project_id:
                return None
            image = FindingEvidenceImage(finding_id=finding_id, image_png=image_png, caption=caption)
            session.add(image)
            session.commit()
            return image.id

    def list_evidence_images(self, finding_id: int) -> list[FindingEvidenceImage]:
        with self.db.session() as session:
            rows = (
                session.query(FindingEvidenceImage)
                .join(FindingRow, FindingEvidenceImage.finding_id == FindingRow.id)
                .filter(FindingEvidenceImage.finding_id == finding_id, FindingRow.project_id == self.project_id)
                .order_by(FindingEvidenceImage.id.asc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def delete_evidence_image(self, image_id: int) -> None:
        with self.db.session() as session:
            image = session.get(FindingEvidenceImage, image_id)
            if image is None:
                return
            finding = session.get(FindingRow, image.finding_id)
            if finding is not None and finding.project_id == self.project_id:
                session.delete(image)
                session.commit()

    def export_verifiable_evidence_package(
        self, output_path: Path, finding_ids: list[int] | None = None,
    ) -> Path:
        """Exporta un .zip autocontenido y verificable (Evidence
        Integrity Engine): para cada hallazgo elegido (todos por defecto)
        incluye la solicitud/respuesta HTTP original, sus capturas de
        pantalla, y un `manifest.json` con el hash SHA-256 de cada
        archivo - firmado con la clave RSA de esta instalacion
        (`core.evidence.signing`). Quien reciba el paquete puede
        verificarlo con `core.evidence.verify_package.verify_package`
        (o el boton "Verificar paquete..." del panel Informes) sin
        necesitar nada mas que el propio archivo .zip: la clave publica
        viaja dentro.
        """
        import datetime as _dt
        import zipfile

        from vulnforge.core.evidence.manifest import (
            EvidenceFileEntry,
            ManifestFindingEntry,
            build_manifest,
            serialize_manifest,
            sha256_hex,
        )
        from vulnforge.core.evidence.signing import ensure_signing_private_key, public_key_pem, sign_bytes
        from vulnforge.core.evidence.verify_package import MANIFEST_FILENAME, PUBLIC_KEY_FILENAME, SIGNATURE_FILENAME

        with self.db.session() as session:
            query = session.query(FindingRow).filter(FindingRow.project_id == self.project_id)
            if finding_ids is not None:
                query = query.filter(FindingRow.id.in_(finding_ids))
            findings = query.order_by(FindingRow.id.asc()).all()

            manifest_entries: list[ManifestFindingEntry] = []
            files_to_write: dict[str, bytes] = {}

            for finding in findings:
                entry = ManifestFindingEntry(
                    finding_id=finding.id, rule_id=finding.rule_id, title=finding.title,
                    severity=finding.severity.value, confidence=finding.confidence.value,
                    url=finding.url, method=finding.method, engine=finding.engine,
                )

                if finding.transaction_id is not None:
                    tx = session.get(HttpTransaction, finding.transaction_id)
                    if tx is not None:
                        request_text = f"{tx.method} {tx.url}\n\n{tx.request_body or ''}".encode("utf-8")
                        response_text = (tx.response_body or "").encode("utf-8")
                        req_path = f"evidencia/{finding.id}/solicitud.txt"
                        resp_path = f"evidencia/{finding.id}/respuesta.txt"
                        files_to_write[req_path] = request_text
                        files_to_write[resp_path] = response_text
                        entry.files.append(EvidenceFileEntry(req_path, sha256_hex(request_text), "Solicitud HTTP original"))
                        entry.files.append(EvidenceFileEntry(resp_path, sha256_hex(response_text), "Respuesta HTTP original"))

                images = (
                    session.query(FindingEvidenceImage)
                    .filter(FindingEvidenceImage.finding_id == finding.id)
                    .order_by(FindingEvidenceImage.id.asc())
                    .all()
                )
                for index, image in enumerate(images, start=1):
                    img_path = f"evidencia/{finding.id}/captura_{index}.png"
                    files_to_write[img_path] = image.image_png
                    entry.files.append(
                        EvidenceFileEntry(img_path, sha256_hex(image.image_png), image.caption or "Captura de pantalla")
                    )

                manifest_entries.append(entry)

            project_name = session.get(Project, self.project_id).name

        generated_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
        manifest = build_manifest(project_name, generated_at, manifest_entries)
        manifest_bytes = serialize_manifest(manifest)

        private_key = ensure_signing_private_key()
        signature = sign_bytes(private_key, manifest_bytes)
        public_pem = public_key_pem(private_key)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(MANIFEST_FILENAME, manifest_bytes)
            archive.writestr(SIGNATURE_FILENAME, signature)
            archive.writestr(PUBLIC_KEY_FILENAME, public_pem)
            for path, data in files_to_write.items():
                archive.writestr(path, data)

        return output_path

    def get_cvss(self, finding_id: int) -> str | None:
        """Devuelve el vector CVSS 3.1 guardado para el hallazgo, o None si
        no tiene uno asignado."""
        with self.db.session() as session:
            finding = session.get(FindingRow, finding_id)
            if finding is None or finding.project_id != self.project_id:
                return None
            row = session.query(FindingCvssScore).filter_by(finding_id=finding_id).one_or_none()
            return row.vector if row is not None else None

    def set_cvss(self, finding_id: int, vector: str) -> bool:
        """Guarda (o reemplaza) el vector CVSS 3.1 del hallazgo. El vector
        se valida ANTES de llamar a esta funcion (en core.cvss.compute_base_score);
        aqui no se recalcula el puntaje para no duplicar la formula."""
        import datetime as _dt

        with self.db.session() as session:
            finding = session.get(FindingRow, finding_id)
            if finding is None or finding.project_id != self.project_id:
                return False
            row = session.query(FindingCvssScore).filter_by(finding_id=finding_id).one_or_none()
            if row is None:
                session.add(FindingCvssScore(finding_id=finding_id, vector=vector))
            else:
                row.vector = vector
                row.updated_at = _dt.datetime.now(_dt.timezone.utc)
            session.commit()
            return True

    def record_scan_snapshot(self) -> ScanSnapshot:
        """Guarda el desglose actual de hallazgos por severidad con la
        fecha/hora de ahora. Se llama al terminar un escaneo (pasivo o
        activo) para poder graficar la tendencia entre escaneos."""
        counts: dict[str, int] = {}
        for f in self.list_findings():
            severity = f.severity.value if hasattr(f.severity, "value") else f.severity
            counts[severity] = counts.get(severity, 0) + 1
        with self.db.session() as session:
            snapshot = ScanSnapshot(
                project_id=self.project_id,
                severity_counts_json=json.dumps(counts),
                total_findings=sum(counts.values()),
            )
            session.add(snapshot)
            session.commit()
            session.refresh(snapshot)
            session.expunge(snapshot)
            return snapshot

    def list_scan_snapshots(self) -> list[ScanSnapshot]:
        with self.db.session() as session:
            rows = (
                session.query(ScanSnapshot)
                .filter_by(project_id=self.project_id)
                .order_by(ScanSnapshot.taken_at.asc())
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def record_transaction(self, **fields) -> HttpTransaction:
        with self.db.session() as session:
            tx = HttpTransaction(project_id=self.project_id, **fields)
            session.add(tx)
            session.commit()
            session.refresh(tx)
            session.expunge(tx)
            return tx

    def list_transactions(self, limit: int = 500) -> list[HttpTransaction]:
        with self.db.session() as session:
            rows = (
                session.query(HttpTransaction)
                .filter(HttpTransaction.project_id == self.project_id)
                .order_by(HttpTransaction.id.desc())
                .limit(limit)
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def record_websocket_message(self, **fields) -> WebSocketMessage:
        with self.db.session() as session:
            msg = WebSocketMessage(project_id=self.project_id, **fields)
            session.add(msg)
            session.commit()
            session.refresh(msg)
            session.expunge(msg)
            return msg

    def list_websocket_messages(self, limit: int = 1000) -> list[WebSocketMessage]:
        with self.db.session() as session:
            rows = (
                session.query(WebSocketMessage)
                .filter(WebSocketMessage.project_id == self.project_id)
                .order_by(WebSocketMessage.id.desc())
                .limit(limit)
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def close(self) -> None:
        self.db.close()


class ProjectManager:
    """Punto de entrada para crear/abrir/listar proyectos en disco."""

    def __init__(self, projects_dir: Path = DEFAULT_PROJECTS_DIR):
        self.projects_dir = ensure_projects_dir(projects_dir)

    def list_projects(self) -> list[ProjectSummary]:
        summaries = []
        for path in sorted(self.projects_dir.glob("*.vfproj")):
            summaries.append(ProjectSummary(file_name=path.name, display_name=path.stem, path=path))
        return summaries

    def create_project(
        self, name: str, description: str = "", allow_private_targets: bool = False
    ) -> OpenProject:
        slug = _slugify(name)
        path = self.projects_dir / f"{slug}.vfproj"
        if path.exists():
            raise FileExistsError(f"Ya existe un proyecto llamado '{slug}'.")

        db = Database(path)
        with db.session() as session:
            project = Project(
                name=name, description=description, allow_private_targets=allow_private_targets
            )
            session.add(project)
            session.commit()
            session.refresh(project)
            project_id = project.id

        return OpenProject(db, project_id)

    def open_project(self, path: Path) -> OpenProject:
        if not path.exists():
            raise FileNotFoundError(f"No existe el archivo de proyecto: {path}")
        db = Database(path)
        with db.session() as session:
            project = session.query(Project).first()
            if project is None:
                raise RuntimeError("El archivo de proyecto esta vacio o corrupto.")
            project_id = project.id
        return OpenProject(db, project_id)

    def delete_project(self, path: Path) -> None:
        if path.exists():
            path.unlink()
