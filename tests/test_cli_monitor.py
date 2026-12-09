"""Pruebas del comando `vulnforge.cli monitor` (monitoreo continuo):
re-escanea, compara contra la corrida anterior guardada en disco, y
avisa por webhook si aparece algo nuevo. El webhook real se reemplaza
con monkeypatch (ya esta probado contra MockTransport en
test_monitoring_webhook.py) para poder verificar que `monitor` lo
LLAMA correctamente, sin tocar la red en estas pruebas.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import vulnforge.cli as cli_module
from vulnforge.cli import main
from vulnforge.core.project_manager import ProjectManager


@pytest.fixture(autouse=True)
def _pro_license_active(monkeypatch):
    # El comando monitor es una funcion Pro (ver core.licensing); estas
    # pruebas verifican el comportamiento del monitoreo en si, no el
    # gate de licencia (eso lo cubre test_license_gating.py), asi que
    # se simula una licencia activa para todas las pruebas de este archivo.
    import vulnforge.core.licensing.store as license_store

    monkeypatch.setattr(license_store, "is_pro_unlocked", lambda *a, **k: True)


@pytest.fixture
def projects_dir(tmp_path) -> Path:
    d = tmp_path / "projects"
    d.mkdir()
    return d


def _make_project(projects_dir: Path, name: str = "monitoreado") -> Path:
    main(["init-project", name, "--dir", str(projects_dir)])
    project_path = projects_dir / f"{name}.vfproj"
    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    project.record_transaction(
        method="GET", url="http://objetivo.test/", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html><body>hola</body></html>", response_size=30, duration_ms=5,
        source="manual",
    )
    return project_path


def test_monitor_without_any_scanner_flag_returns_2(projects_dir):
    project_path = _make_project(projects_dir)
    rc = main(["monitor", str(project_path), "--passive"])
    # con --passive si corre; probamos el caso SIN flags por separado:
    assert rc in (0, 1)
    rc2 = main(["monitor", str(project_path)])
    assert rc2 == 2


def test_first_run_creates_baseline_and_returns_0(projects_dir):
    project_path = _make_project(projects_dir)
    rc = main(["monitor", str(project_path), "--passive"])
    assert rc == 0
    baseline = project_path.with_suffix(".baseline.json")
    assert baseline.exists()
    data = json.loads(baseline.read_text(encoding="utf-8"))
    assert len(data["findings"]) > 0  # pagina sin headers de seguridad -> hallazgos reales


def test_second_run_with_no_new_findings_returns_0(projects_dir):
    project_path = _make_project(projects_dir)
    main(["monitor", str(project_path), "--passive"])  # primera corrida: crea baseline
    rc = main(["monitor", str(project_path), "--passive"])  # segunda: mismos hallazgos
    assert rc == 0


def test_new_transaction_produces_new_finding_and_exit_code_1(projects_dir):
    project_path = _make_project(projects_dir)
    main(["monitor", str(project_path), "--passive"])  # baseline

    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    project.record_transaction(
        method="GET", url="http://objetivo.test/otra-pagina", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html><body>otra pagina insegura</body></html>", response_size=30, duration_ms=5,
        source="manual",
    )

    rc = main(["monitor", str(project_path), "--passive"])
    assert rc == 1


def test_webhook_is_called_when_new_findings_appear(projects_dir, monkeypatch):
    project_path = _make_project(projects_dir)
    main(["monitor", str(project_path), "--passive"])  # baseline

    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    project.record_transaction(
        method="GET", url="http://objetivo.test/pagina-nueva", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html>nueva</html>", response_size=10, duration_ms=5, source="manual",
    )

    calls = []

    def _fake_webhook(url, project_name, summary, titles, webhook_format="generic", **kwargs):
        calls.append((url, project_name, summary, titles, webhook_format))
        return True, ""

    monkeypatch.setattr(cli_module, "send_webhook_notification", _fake_webhook)

    rc = main([
        "monitor", str(project_path), "--passive",
        "--webhook", "https://hooks.slack.com/fake", "--webhook-format", "slack",
    ])
    assert rc == 1
    assert len(calls) == 1
    assert calls[0][0] == "https://hooks.slack.com/fake"
    assert calls[0][4] == "slack"
    assert calls[0][2]["nuevos"] >= 1


def test_webhook_failure_is_reported_but_does_not_change_exit_code(projects_dir, monkeypatch, capsys):
    project_path = _make_project(projects_dir)
    main(["monitor", str(project_path), "--passive"])

    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    project.record_transaction(
        method="GET", url="http://objetivo.test/pagina-nueva-2", request_headers={}, request_body="",
        status_code=200, response_headers={"Content-Type": "text/html"},
        response_body="<html>nueva 2</html>", response_size=10, duration_ms=5, source="manual",
    )

    monkeypatch.setattr(
        cli_module, "send_webhook_notification",
        lambda *a, **k: (False, "no se pudo contactar"),
    )

    rc = main(["monitor", str(project_path), "--passive", "--webhook", "https://caido.test/x"])
    assert rc == 1
    assert "no se pudo contactar" in capsys.readouterr().err


def test_custom_baseline_path_is_used(projects_dir, tmp_path):
    project_path = _make_project(projects_dir)
    custom_baseline = tmp_path / "mi_base.json"
    rc = main(["monitor", str(project_path), "--passive", "--baseline", str(custom_baseline)])
    assert rc == 0
    assert custom_baseline.exists()
    assert not project_path.with_suffix(".baseline.json").exists()
