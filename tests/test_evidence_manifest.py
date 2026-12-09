"""Pruebas de core.evidence.manifest: construccion y serializacion
canonica (deterministica) del manifiesto de evidencia."""
from __future__ import annotations

from vulnforge.core.evidence.manifest import (
    EvidenceFileEntry,
    ManifestFindingEntry,
    build_manifest,
    serialize_manifest,
    sha256_hex,
)


def test_sha256_hex_is_stable_and_correct_length():
    digest = sha256_hex(b"hola")
    assert len(digest) == 64
    assert digest == sha256_hex(b"hola")  # determinista
    assert digest != sha256_hex(b"chau")


def test_build_manifest_includes_version_and_findings():
    entry = ManifestFindingEntry(
        finding_id=1, rule_id="sqli-error-based", title="SQLi", severity="high", confidence="confirmed",
        url="http://x/", method="GET", engine="active",
        files=[EvidenceFileEntry("evidencia/1/solicitud.txt", sha256_hex(b"req"), "Solicitud original")],
    )
    manifest = build_manifest("MiProyecto", "2026-01-01T00:00:00+00:00", [entry])
    assert manifest["project_name"] == "MiProyecto"
    assert manifest["generated_at"] == "2026-01-01T00:00:00+00:00"
    assert "vulnforgeth_version" in manifest
    assert len(manifest["findings"]) == 1
    assert manifest["findings"][0]["rule_id"] == "sqli-error-based"
    assert manifest["findings"][0]["files"][0]["sha256"] == sha256_hex(b"req")


def test_serialize_manifest_is_deterministic_regardless_of_dict_construction_order():
    manifest_a = {"b": 2, "a": 1}
    manifest_b = {"a": 1, "b": 2}
    assert serialize_manifest(manifest_a) == serialize_manifest(manifest_b)


def test_serialize_manifest_changes_if_content_changes():
    manifest_a = build_manifest("Proyecto", "2026-01-01T00:00:00+00:00", [])
    manifest_b = build_manifest("Proyecto", "2026-01-02T00:00:00+00:00", [])
    assert serialize_manifest(manifest_a) != serialize_manifest(manifest_b)
