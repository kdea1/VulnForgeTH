"""Prueba de integracion de punta a punta: exportar un proyecto real
como paquete de evidencia verificable, confirmar que se verifica como
autentico, y confirmar que CUALQUIER alteracion posterior (un byte de
una captura, o del propio manifiesto) hace que la verificacion falle."""
from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from vulnforge.core.evidence.verify_package import verify_package
from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


@pytest.fixture
def project(tmp_path: Path):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("EvidenciaVerificable")
    yield proj
    proj.close()


def _setup_project_with_finding_and_evidence(project):
    tx = project.record_transaction(
        method="POST", url="http://objetivo.test/login", request_headers={}, request_body="user=admin&pass=x",
        status_code=200, response_headers={}, response_body="bienvenido admin",
        response_size=16, duration_ms=5.0, error="", source="repeater",
    )
    project.record_standalone_finding(
        Finding(
            rule_id="sqli-boolean-based", title="Posible SQL Injection", category="sql-injection",
            severity="high", confidence="potential", url="http://objetivo.test/login", method="POST",
            evidence="la respuesta cambia segun la condicion", description="desc", recommendation="reco",
            transaction_id=tx.id, engine="active",
        )
    )
    finding = project.list_findings()[0]
    project.add_evidence_image(finding.id, b"\x89PNG\r\n\x1a\nfalsa-imagen-de-prueba", caption="Captura de prueba")
    return finding


def test_exported_package_verifies_as_authentic(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    result = verify_package(zip_path)
    assert result.valid is True
    assert result.signature_valid is True
    assert result.tampered_files == []
    assert result.missing_files == []


def test_tampering_with_an_evidence_file_is_detected(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    # Reescribe el zip con la captura alterada (sin volver a firmar nada).
    with zipfile.ZipFile(zip_path, "r") as original:
        names = original.namelist()
        contents = {name: original.read(name) for name in names}
    image_path = next(n for n in names if n.endswith(".png"))
    contents[image_path] = contents[image_path] + b"-alterado"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as rewritten:
        for name, data in contents.items():
            rewritten.writestr(name, data)

    result = verify_package(zip_path)
    assert result.valid is False
    assert image_path in result.tampered_files
    assert result.signature_valid is True  # el manifiesto en si no cambio


def test_tampering_with_the_manifest_itself_is_detected(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    with zipfile.ZipFile(zip_path, "r") as original:
        names = original.namelist()
        contents = {name: original.read(name) for name in names}
    contents["manifest.json"] = contents["manifest.json"].replace(b"EvidenciaVerificable", b"ProyectoFalsificado")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as rewritten:
        for name, data in contents.items():
            rewritten.writestr(name, data)

    result = verify_package(zip_path)
    assert result.valid is False
    assert result.signature_valid is False


def test_authentic_package_exposes_its_signer_fingerprint(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    result = verify_package(zip_path)
    assert result.signer_fingerprint
    assert ":" in result.signer_fingerprint
    assert result.fingerprint_matches is None  # no se pidio verificar contra ninguna


def test_matching_expected_fingerprint_passes(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    real_fingerprint = verify_package(zip_path).signer_fingerprint
    result = verify_package(zip_path, expected_signer_fingerprint=real_fingerprint)
    assert result.valid is True
    assert result.fingerprint_matches is True


def test_mismatched_expected_fingerprint_fails_even_if_everything_else_is_valid(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    result = verify_package(zip_path, expected_signer_fingerprint="0000:0000:0000:0000")
    assert result.valid is False
    assert result.signature_valid is True
    assert result.tampered_files == []
    assert result.fingerprint_matches is False


def test_expected_fingerprint_comparison_ignores_colons_case_and_spacing(project, tmp_path):
    _setup_project_with_finding_and_evidence(project)
    zip_path = tmp_path / "paquete.zip"
    project.export_verifiable_evidence_package(zip_path)

    real_fingerprint = verify_package(zip_path).signer_fingerprint
    noisy = real_fingerprint.upper().replace(":", "  ")
    result = verify_package(zip_path, expected_signer_fingerprint=noisy)
    assert result.fingerprint_matches is True


def test_export_only_includes_selected_findings(project, tmp_path):
    finding = _setup_project_with_finding_and_evidence(project)
    project.record_standalone_finding(
        Finding(
            rule_id="xss-reflected", title="Otro hallazgo", category="xss", severity="medium",
            confidence="potential", url="http://objetivo.test/buscar", method="GET",
            evidence="e", description="d", recommendation="r", engine="active",
        )
    )
    zip_path = tmp_path / "solo_uno.zip"
    project.export_verifiable_evidence_package(zip_path, finding_ids=[finding.id])

    with zipfile.ZipFile(zip_path, "r") as archive:
        import json
        manifest = json.loads(archive.read("manifest.json"))
    assert len(manifest["findings"]) == 1
    assert manifest["findings"][0]["finding_id"] == finding.id
