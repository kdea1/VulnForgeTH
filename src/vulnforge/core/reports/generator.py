"""Construye los datos de un informe (seccion 20 de la especificacion) a
partir de un proyecto: portada, alcance, metodologia, resumen
ejecutivo, hallazgos (con la evidencia redactada), limitaciones y que
se probo frente a que no.

Logica pura sobre datos ya obtenidos del proyecto (no vuelve a tocar la
red): separa claramente "generar los datos del informe" de "convertir
esos datos a un formato de archivo" (ver `exporters.py` / `pdf.py`).
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field

from vulnforge.core.cvss import InvalidCvssVectorError, compute_base_score
from vulnforge.core.reports.redaction import redact_evidence_text

METHODOLOGY_TEXT = (
    "Las pruebas se organizaron siguiendo la metodologia de la OWASP Web "
    "Security Testing Guide (WSTG) como referencia: reconocimiento pasivo "
    "del trafico ya observado, analisis activo no destructivo sobre "
    "parametros detectados, y comparacion de permisos entre identidades "
    "de prueba autorizadas. VulnForgeTH no afirma cumplir "
    "completamente ningun estandar solo por detectar algunos de los "
    "problemas que ese estandar cubre."
)

# Debe describir lo que la herramienta hace HOY: este texto va tal cual
# en los informes que se entregan al cliente.
LIMITATIONS_TEXT = (
    "Este informe solo cubre lo que se escaneo efectivamente durante esta "
    "sesion (el historial HTTP registrado hasta el momento de generarlo). "
    "La deteccion de XSS cubre reflejado y almacenado, pero no DOM-based "
    "(no se analiza la ejecucion de JavaScript en el navegador). SSRF y XXE "
    "solo se confirman cuando el backend alcanza un listener local del "
    "propio escaner (modo laboratorio). Command Injection y HTTP Request "
    "Smuggling se detectan por temporizacion, lo que puede dar falsos "
    "positivos ante latencia de red. La correlacion con CVEs se basa en la "
    "version que anuncia el banner del servidor, no en una prueba de "
    "explotacion. Las cadenas de ataque son hipotesis por coincidencia en "
    "el mismo host. El trafico WebSocket se registra pero no se prueba "
    "activamente. Los hallazgos de confianza 'potential' o 'informative' "
    "requieren verificacion manual antes de tratarse como confirmados."
)


@dataclass
class ReportFinding:
    id: int
    engine: str
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    status: str
    url: str
    method: str
    evidence: str
    description: str
    recommendation: str
    analyst_notes: str
    evidence_images: list = field(default_factory=list)  # list[(png_bytes, caption)]
    cvss_vector: str = ""
    cvss_score: float | None = None
    cvss_severity: str = ""


@dataclass
class ScopeRuleSummary:
    rule_type: str
    host_pattern: str
    path_prefix: str


@dataclass
class ReportData:
    project_name: str
    generated_at: str
    scope_rules: list[ScopeRuleSummary]
    allow_private_targets: bool
    total_transactions_tested: int
    severity_counts: dict[str, int]
    confidence_counts: dict[str, int]
    findings: list[ReportFinding] = field(default_factory=list)
    methodology: str = METHODOLOGY_TEXT
    limitations: str = LIMITATIONS_TEXT


def build_report(project) -> ReportData:
    """`project` es un `OpenProject` ya abierto."""
    model = project.model
    raw_findings = project.list_findings()
    transactions = project.list_transactions(limit=100_000)
    scope_rules = project.list_scope_rules()

    severity_counts: dict[str, int] = {}
    confidence_counts: dict[str, int] = {}
    report_findings: list[ReportFinding] = []

    for f in raw_findings:
        severity = f.severity.value
        confidence = f.confidence.value
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        confidence_counts[confidence] = confidence_counts.get(confidence, 0) + 1

        images = [(img.image_png, img.caption) for img in project.list_evidence_images(f.id)]
        cvss_vector = project.get_cvss(f.id) or ""
        cvss_score = None
        cvss_severity = ""
        if cvss_vector:
            try:
                cvss_result = compute_base_score(cvss_vector)
                cvss_score, cvss_severity = cvss_result.score, cvss_result.severity
            except InvalidCvssVectorError:
                cvss_vector = ""
        report_findings.append(
            ReportFinding(
                id=f.id, engine=f.engine, rule_id=f.rule_id, title=f.title,
                category=f.category, severity=severity, confidence=confidence,
                status=f.status.value, url=f.url, method=f.method,
                evidence=redact_evidence_text(f.evidence),
                description=f.description, recommendation=f.recommendation,
                analyst_notes=f.analyst_notes, evidence_images=images,
                cvss_vector=cvss_vector, cvss_score=cvss_score, cvss_severity=cvss_severity,
            )
        )

    return ReportData(
        project_name=model.name,
        generated_at=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        scope_rules=[
            ScopeRuleSummary(r.rule_type.value, r.host_pattern, r.path_prefix) for r in scope_rules
        ],
        allow_private_targets=model.allow_private_targets,
        total_transactions_tested=len(transactions),
        severity_counts=severity_counts,
        confidence_counts=confidence_counts,
        findings=report_findings,
    )
