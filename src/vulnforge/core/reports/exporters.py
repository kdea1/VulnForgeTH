"""Convierte un `ReportData` ya construido a JSON, CSV o HTML.

El formato JSON es ademas el que usa `scan_diff.py` para comparar dos
informes exportados en momentos distintos (seccion 14: "Comparador de
escaneos"), por eso conserva todos los campos del hallazgo sin perdidas.
"""
from __future__ import annotations

import csv
import html
import io
import json
from dataclasses import asdict

from vulnforge import __version__ as _APP_VERSION
from vulnforge.core.classification import classify
from vulnforge.core.reports.generator import ReportData, ReportFinding, ScopeRuleSummary

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

# SARIF (seccion "Exportacion SARIF/CI"): mapeo de nuestra severidad al
# "level" que entiende SARIF y, con el, GitHub Code Scanning/Azure
# DevOps/etc. - "error" bloquea un check de CI segun como lo configure
# cada pipeline, "warning" y "note" no.
_SARIF_LEVEL = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "informational": "note",
}
# "security-severity" es una propiedad que GitHub Code Scanning lee para
# ordenar/filtrar por severidad numerica (0.0-10.0, estilo CVSS) en vez
# de solo por "level"; sin ella todo aparece como gravedad generica.
_SARIF_SECURITY_SEVERITY = {
    "critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.5", "informational": "0.0",
}
SARIF_SCHEMA_URI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def to_dict(report: ReportData) -> dict:
    return asdict(report)


def to_json(report: ReportData) -> str:
    return json.dumps(to_dict(report), indent=2, ensure_ascii=False)


def from_json(text: str) -> ReportData:
    """Reconstruye un ReportData desde un JSON exportado previamente
    (usado por el comparador de escaneos para leer un informe anterior).
    """
    data = json.loads(text)
    return ReportData(
        project_name=data["project_name"],
        generated_at=data["generated_at"],
        scope_rules=[ScopeRuleSummary(**r) for r in data.get("scope_rules", [])],
        allow_private_targets=data.get("allow_private_targets", False),
        total_transactions_tested=data.get("total_transactions_tested", 0),
        severity_counts=data.get("severity_counts", {}),
        confidence_counts=data.get("confidence_counts", {}),
        findings=[ReportFinding(**f) for f in data.get("findings", [])],
        methodology=data.get("methodology", ""),
        limitations=data.get("limitations", ""),
    )


def to_csv(report: ReportData) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["id", "engine", "severity", "confidence", "status", "rule_id", "title",
         "category", "method", "url", "evidence", "description", "recommendation", "analyst_notes"]
    )
    for f in report.findings:
        writer.writerow(
            [f.id, f.engine, f.severity, f.confidence, f.status, f.rule_id, f.title,
             f.category, f.method, f.url, f.evidence, f.description, f.recommendation, f.analyst_notes]
        )
    return buffer.getvalue()


def to_sarif(report: ReportData) -> str:
    """Convierte el informe a SARIF 2.1.0 (Static Analysis Results
    Interchange Format), el formato que entienden GitHub Code Scanning,
    Azure DevOps y la mayoria de pipelines de CI/CD - ninguno de los
    otros formatos (HTML/PDF/JSON/CSV) se integra directamente ahi.

    Como VulnForge es un escaner DINAMICO (DAST: prueba una app en
    ejecucion), no uno ESTATICO (SAST: analiza codigo fuente), no hay un
    archivo+linea real al que apuntar - se usa la URL de cada hallazgo
    como `artifactLocation.uri`, la misma convencion que usa el
    exportador SARIF oficial de OWASP ZAP para resultados DAST.
    """
    # Una entrada en "rules" por cada rule_id unico (SARIF las separa de
    # los resultados individuales: muchos hallazgos del mismo rule_id
    # comparten una sola definicion de regla).
    rules_by_id: dict[str, dict] = {}
    for f in report.findings:
        if f.rule_id in rules_by_id:
            continue
        tags = ["security"]
        if f.category:
            tags.append(f.category)
        classification = classify(f.rule_id)
        # GitHub Code Scanning muestra los tags "external/cwe/cwe-NNN" como
        # la CWE del hallazgo, y agrupa por el tag de OWASP.
        if classification is not None:
            tags.append(f"external/cwe/{classification.cwe_id.lower()}")
            tags.append(classification.owasp_id)
        rules_by_id[f.rule_id] = {
            "id": f.rule_id,
            "name": f.title,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.description or f.title},
            "help": {"text": f.recommendation or ""},
            "properties": {
                "security-severity": _SARIF_SECURITY_SEVERITY.get(f.severity, "0.0"),
                "tags": tags,
                **({"cwe": classification.cwe_id, "owasp": classification.owasp_name}
                   if classification is not None else {}),
            },
        }

    results = [
        {
            "ruleId": f.rule_id,
            "ruleIndex": list(rules_by_id.keys()).index(f.rule_id),
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.evidence or f.description or f.title},
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": f.url or "about:blank"}}}
            ],
            "properties": {
                "confidence": f.confidence,
                "engine": f.engine,
                "method": f.method,
            },
        }
        for f in report.findings
    ]

    sarif = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnForgeTH",
                        "version": _APP_VERSION,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _esc(text: str) -> str:
    return html.escape(text or "")


def to_html(report: ReportData) -> str:
    sorted_findings = sorted(
        report.findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 99)
    )

    severity_rows = "".join(
        f"<tr><td>{_esc(sev)}</td><td>{count}</td></tr>"
        for sev, count in sorted(report.severity_counts.items(), key=lambda kv: _SEVERITY_ORDER.get(kv[0], 99))
    )
    scope_rows = "".join(
        f"<tr><td>{_esc(r.rule_type)}</td><td>{_esc(r.host_pattern)}</td><td>{_esc(r.path_prefix)}</td></tr>"
        for r in report.scope_rules
    )
    finding_blocks = "".join(
        f"""
        <div class="finding severity-{_esc(f.severity)}">
          <h3>[{_esc(f.severity.upper())}] {_esc(f.title)}</h3>
          <p><b>Confianza:</b> {_esc(f.confidence)} &nbsp; <b>Estado:</b> {_esc(f.status)}
             &nbsp; <b>Motor:</b> {_esc(f.engine)} &nbsp; <b>Regla:</b> {_esc(f.rule_id)}</p>
          <p><b>{_esc(f.method)}</b> {_esc(f.url)}</p>
          <p><b>Evidencia:</b></p><pre>{_esc(f.evidence)}</pre>
          <p><b>Descripcion:</b> {_esc(f.description)}</p>
          <p><b>Recomendacion:</b> {_esc(f.recommendation)}</p>
          {f'<p><b>Notas del analista:</b> {_esc(f.analyst_notes)}</p>' if f.analyst_notes else ''}
        </div>
        """
        for f in sorted_findings
    )

    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<title>Informe de seguridad - {_esc(report.project_name)}</title>
<style>
body {{ font-family: sans-serif; background:#0f1117; color:#e4e6ec; margin: 2rem; }}
h1, h2, h3 {{ color: #8a8fff; }}
table {{ border-collapse: collapse; margin-bottom: 1.5rem; }}
td, th {{ border: 1px solid #333; padding: 4px 10px; text-align: left; }}
pre {{ background:#1a1c28; padding: 8px; white-space: pre-wrap; word-break: break-all; }}
.finding {{ border: 1px solid #333; border-radius: 6px; padding: 12px; margin-bottom: 14px; }}
.severity-critical, .severity-high {{ border-left: 6px solid #c7303f; }}
.severity-medium {{ border-left: 6px solid #e0c23f; }}
.severity-low {{ border-left: 6px solid #8a8fff; }}
.severity-informational {{ border-left: 6px solid #a9adc1; }}
</style></head>
<body>
<h1>Informe de auditoria de seguridad</h1>
<p><b>Proyecto:</b> {_esc(report.project_name)} &nbsp; <b>Generado:</b> {_esc(report.generated_at)}</p>

<h2>Metodologia</h2>
<p>{_esc(report.methodology)}</p>

<h2>Alcance autorizado</h2>
<table><tr><th>Tipo</th><th>Host</th><th>Ruta</th></tr>{scope_rows}</table>
<p>Modo laboratorio (objetivos privados/loopback permitidos): {report.allow_private_targets}</p>

<h2>Resumen ejecutivo</h2>
<p>Transacciones HTTP analizadas: {report.total_transactions_tested} &nbsp;
   Hallazgos totales: {len(report.findings)}</p>
<table><tr><th>Severidad</th><th>Cantidad</th></tr>{severity_rows}</table>

<h2>Hallazgos</h2>
{finding_blocks if finding_blocks else "<p>No se registraron hallazgos.</p>"}

<h2>Limitaciones del analisis</h2>
<p>{_esc(report.limitations)}</p>
</body></html>
"""
