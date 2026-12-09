"""Pruebas del modo CLI/headless (vulnforge.cli): el gap de integrar la
herramienta en un pipeline de CI sin abrir la interfaz grafica.

Llama a `vulnforge.cli.main()` directamente (sin subprocess, para que
las pruebas sean rapidas) y verifica tanto la salida como los efectos
reales sobre el `.vfproj` (hallazgos persistidos, archivos de informe
escritos) y, sobre todo, el CODIGO DE SALIDA de `ci-gate` - la pieza
que de verdad importa para que un pipeline rompa el build o no.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnforge.cli import main
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture
def projects_dir(tmp_path) -> Path:
    d = tmp_path / "projects"
    d.mkdir()
    return d


def test_init_project_creates_vfproj_file(projects_dir, capsys):
    rc = main(["init-project", "Mi Proyecto", "--dir", str(projects_dir)])
    assert rc == 0
    assert (projects_dir / "Mi_Proyecto.vfproj").exists()
    out = capsys.readouterr().out
    assert "Mi_Proyecto.vfproj" in out


def test_add_scope_persists_rule(projects_dir):
    main(["init-project", "proy1", "--dir", str(projects_dir), "--allow-private"])
    project_path = projects_dir / "proy1.vfproj"

    rc = main(["add-scope", str(project_path), "--host", "*.objetivo.test", "--type", "allow"])
    assert rc == 0

    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    rules = project.list_scope_rules()
    assert len(rules) == 1
    assert rules[0].host_pattern == "*.objetivo.test"


def _make_project_with_insecure_transaction(projects_dir: Path) -> Path:
    main(["init-project", "proy_scan", "--dir", str(projects_dir)])
    project_path = projects_dir / "proy_scan.vfproj"
    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    # Respuesta HTML sin ningun encabezado de seguridad -> el escaner
    # pasivo ya existente (Fase 5) debe encontrar varios hallazgos reales,
    # sin necesitar red ni mockear nada.
    project.record_transaction(
        method="GET", url="http://objetivo.test/", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html><body>hola</body></html>", response_size=30, duration_ms=5,
        source="manual",
    )
    return project_path


def test_scan_passive_finds_and_persists_real_findings(projects_dir):
    project_path = _make_project_with_insecure_transaction(projects_dir)
    rc = main(["scan", str(project_path), "--passive"])
    assert rc == 0

    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    findings = project.list_findings()
    assert len(findings) > 0
    assert all(f.engine == "passive" for f in findings)


def test_scan_without_any_flag_fails_with_code_2(projects_dir):
    project_path = _make_project_with_insecure_transaction(projects_dir)
    rc = main(["scan", str(project_path)])
    assert rc == 2


def test_report_json_contains_the_real_findings(projects_dir, tmp_path):
    project_path = _make_project_with_insecure_transaction(projects_dir)
    main(["scan", str(project_path), "--passive"])

    out_path = tmp_path / "informe.json"
    rc = main(["report", str(project_path), "--format", "json", "--out", str(out_path)])
    assert rc == 0
    assert out_path.exists()

    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["total_transactions_tested"] == 1
    assert len(data["findings"]) > 0


def test_report_sarif_is_valid_json_with_expected_shape(projects_dir, tmp_path):
    project_path = _make_project_with_insecure_transaction(projects_dir)
    main(["scan", str(project_path), "--passive"])

    out_path = tmp_path / "informe.sarif"
    rc = main(["report", str(project_path), "--format", "sarif", "--out", str(out_path)])
    assert rc == 0
    sarif = json.loads(out_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert "runs" in sarif


def test_ci_gate_passes_when_no_findings_meet_threshold(projects_dir):
    main(["init-project", "proy_limpio", "--dir", str(projects_dir)])
    project_path = projects_dir / "proy_limpio.vfproj"
    # Sin transacciones ni hallazgos: no hay nada por encima de ningun umbral.
    rc = main(["ci-gate", str(project_path), "--fail-on", "low"])
    assert rc == 0


def test_ci_gate_fails_when_a_finding_meets_the_threshold(projects_dir):
    project_path = _make_project_with_insecure_transaction(projects_dir)
    main(["scan", str(project_path), "--passive"])

    # El escaner pasivo sobre una pagina sin ningun header de seguridad
    # genera hallazgos de severidad 'low' como minimo (headers ausentes).
    rc_low = main(["ci-gate", str(project_path), "--fail-on", "low"])
    assert rc_low == 1

    # Pero no deberia haber nada de severidad 'critical' en este caso.
    rc_critical = main(["ci-gate", str(project_path), "--fail-on", "critical"])
    assert rc_critical == 0


def _make_project_with_high_but_potential_js_finding(projects_dir: Path) -> Path:
    main(["init-project", "proy_js", "--dir", str(projects_dir)])
    project_path = projects_dir / "proy_js.vfproj"
    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    # Un .js con eval(document.referrer): el analizador DOM-XSS genera un
    # hallazgo de severidad HIGH pero confianza POTENTIAL (correlacion
    # fuente->sink, no confirmada).
    project.record_transaction(
        method="GET", url="http://objetivo.test/app.js", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "application/javascript"},
        response_body="eval(document.referrer)", response_size=25, duration_ms=5,
        source="manual",
    )
    project.scan_history_for_js_secrets()
    return project_path


def test_ci_gate_does_not_break_on_unconfirmed_heuristic_by_default(projects_dir):
    # Una heuristica HIGH pero POTENTIAL (correlacion DOM-XSS) NO debe
    # romper el build por defecto: el piso de confianza es high_confidence.
    project_path = _make_project_with_high_but_potential_js_finding(projects_dir)
    rc = main(["ci-gate", str(project_path), "--fail-on", "high"])
    assert rc == 0


def test_ci_gate_counts_potential_findings_when_floor_is_lowered(projects_dir):
    # Con --min-confidence potential, esa misma heuristica SI cuenta.
    project_path = _make_project_with_high_but_potential_js_finding(projects_dir)
    rc = main(["ci-gate", str(project_path), "--fail-on", "high", "--min-confidence", "potential"])
    assert rc == 1


def test_validate_on_seed_corpus_passes_thresholds():
    # El corpus semilla da 100% precision/recall con el motor pasivo, asi
    # que el comando sale 0 incluso exigiendo los umbrales al maximo.
    corpus = Path(__file__).resolve().parents[1] / "validation_corpus" / "passive"
    rc = main(["validate", str(corpus), "--min-precision", "1.0", "--min-recall", "1.0"])
    assert rc == 0


def test_validate_fails_when_threshold_not_met(tmp_path):
    # Un caso que ESPERA una regla que el motor pasivo no produce -> recall
    # < 1.0 -> el comando gatea (sale 1).
    case = {
        "id": "falso-negativo-forzado", "method": "GET", "url": "https://x.test/",
        "response_headers": {}, "expected_rule_ids": ["regla-que-no-existe"],
    }
    (tmp_path / "caso.json").write_text(json.dumps(case), encoding="utf-8")
    rc = main(["validate", str(tmp_path), "--min-recall", "1.0"])
    assert rc == 1


def test_validate_rejects_a_missing_corpus(tmp_path):
    rc = main(["validate", str(tmp_path / "no-existe")])
    assert rc == 2


def test_ci_gate_can_also_export_a_report(projects_dir, tmp_path):
    project_path = _make_project_with_insecure_transaction(projects_dir)
    main(["scan", str(project_path), "--passive"])

    out_path = tmp_path / "gate.sarif"
    main(["ci-gate", str(project_path), "--fail-on", "critical", "--format", "sarif", "--out", str(out_path)])
    assert out_path.exists()
    sarif = json.loads(out_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"


def test_scan_project_that_does_not_exist_exits_with_code_2(projects_dir):
    rc = main(["scan", str(projects_dir / "no_existe.vfproj"), "--passive"])
    assert rc == 2
