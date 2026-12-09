"""Pruebas de los comandos `vulnforge.cli export-evidence` y
`verify-evidence` de punta a punta."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.cli import main
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def projects_dir(tmp_path) -> Path:
    d = tmp_path / "projects"
    d.mkdir()
    return d


def _make_project_with_finding(projects_dir: Path) -> Path:
    main(["init-project", "conevidencia", "--dir", str(projects_dir)])
    project_path = projects_dir / "conevidencia.vfproj"
    project = ProjectManager(projects_dir=projects_dir).open_project(project_path)
    project.record_standalone_finding(
        Finding(
            rule_id="xss-reflected", title="XSS reflejado", category="xss", severity="high",
            confidence="confirmed", url="http://objetivo.test/buscar?q=1", method="GET",
            evidence="e", description="d", recommendation="r", engine="active",
        )
    )
    project.close()
    return project_path


def test_export_then_verify_succeeds(projects_dir, tmp_path):
    project_path = _make_project_with_finding(projects_dir)
    out_zip = tmp_path / "paquete.zip"

    rc_export = main(["export-evidence", str(project_path), "--out", str(out_zip)])
    assert rc_export == 0
    assert out_zip.exists()

    rc_verify = main(["verify-evidence", str(out_zip)])
    assert rc_verify == 0


def test_verify_a_nonexistent_file_fails(tmp_path):
    rc = main(["verify-evidence", str(tmp_path / "no-existe.zip")])
    assert rc == 1


def test_show_signing_fingerprint_prints_something(capsys):
    rc = main(["show-signing-fingerprint"])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert ":" in out


def test_verify_with_matching_expect_fingerprint_succeeds(projects_dir, tmp_path, capsys):
    project_path = _make_project_with_finding(projects_dir)
    out_zip = tmp_path / "paquete.zip"
    main(["export-evidence", str(project_path), "--out", str(out_zip)])

    capsys.readouterr()  # descarta la salida de los comandos anteriores
    main(["show-signing-fingerprint"])
    fingerprint = capsys.readouterr().out.strip()

    rc_verify = main(["verify-evidence", str(out_zip), "--expect-fingerprint", fingerprint])
    assert rc_verify == 0


def test_verify_with_wrong_expect_fingerprint_fails(projects_dir, tmp_path):
    project_path = _make_project_with_finding(projects_dir)
    out_zip = tmp_path / "paquete.zip"
    main(["export-evidence", str(project_path), "--out", str(out_zip)])

    rc_verify = main(["verify-evidence", str(out_zip), "--expect-fingerprint", "0000:0000:0000:0000"])
    assert rc_verify == 1
