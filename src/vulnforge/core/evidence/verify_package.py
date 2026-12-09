"""Reverifica un paquete de evidencia exportado (ver
`core.project_manager.export_verifiable_evidence_package`): confirma
que la firma del manifiesto sigue siendo valida Y que cada archivo
listado en el manifiesto tiene EXACTAMENTE el hash que declara -
cualquier byte modificado despues de exportar el paquete (en el
manifiesto, en una captura, en el texto de una solicitud) hace que
esto falle.
"""
from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from vulnforge.core.evidence.manifest import sha256_hex
from vulnforge.core.evidence.signing import public_key_fingerprint, verify_signature

MANIFEST_FILENAME = "manifest.json"
SIGNATURE_FILENAME = "manifest.sig"
PUBLIC_KEY_FILENAME = "signer_public_key.pem"


@dataclass
class PackageVerificationResult:
    valid: bool
    signature_valid: bool
    tampered_files: list[str] = field(default_factory=list)
    missing_files: list[str] = field(default_factory=list)
    reason: str = ""
    # Huella de la clave publica embebida en el paquete (siempre
    # calculada, aunque no se pida verificarla contra nada) y si
    # coincide con la que se esperaba - None cuando no se pidio
    # verificarla contra una huella de confianza.
    signer_fingerprint: str = ""
    fingerprint_matches: bool | None = None


def _normalize_fingerprint(value: str) -> str:
    return value.strip().lower().replace(":", "").replace(" ", "")


def verify_package(
    zip_path: Path, expected_signer_fingerprint: str | None = None
) -> PackageVerificationResult:
    try:
        archive = zipfile.ZipFile(zip_path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        return PackageVerificationResult(valid=False, signature_valid=False, reason=f"No se pudo abrir el paquete: {exc}")

    with archive:
        names = set(archive.namelist())
        required = {MANIFEST_FILENAME, SIGNATURE_FILENAME, PUBLIC_KEY_FILENAME}
        missing_core = required - names
        if missing_core:
            return PackageVerificationResult(
                valid=False, signature_valid=False,
                reason=f"Faltan archivos esenciales del paquete: {sorted(missing_core)}",
            )

        manifest_bytes = archive.read(MANIFEST_FILENAME)
        signature = archive.read(SIGNATURE_FILENAME)
        public_key_pem = archive.read(PUBLIC_KEY_FILENAME)

        signature_valid = verify_signature(public_key_pem, manifest_bytes, signature)
        signer_fingerprint = public_key_fingerprint(public_key_pem)
        fingerprint_matches = (
            _normalize_fingerprint(signer_fingerprint) == _normalize_fingerprint(expected_signer_fingerprint)
            if expected_signer_fingerprint is not None
            else None
        )

        try:
            manifest = json.loads(manifest_bytes)
        except ValueError:
            return PackageVerificationResult(
                valid=False, signature_valid=signature_valid, reason="El manifiesto no es JSON valido.",
                signer_fingerprint=signer_fingerprint, fingerprint_matches=fingerprint_matches,
            )

        tampered_files: list[str] = []
        missing_files: list[str] = []
        for finding in manifest.get("findings", []):
            for file_entry in finding.get("files", []):
                path = file_entry.get("path", "")
                expected_hash = file_entry.get("sha256", "")
                if path not in names:
                    missing_files.append(path)
                    continue
                actual_hash = sha256_hex(archive.read(path))
                if actual_hash != expected_hash:
                    tampered_files.append(path)

    valid = signature_valid and not tampered_files and not missing_files and fingerprint_matches is not False
    if not signature_valid:
        reason = "La firma del manifiesto NO es valida - el manifiesto fue alterado despues de firmarse, o la clave publica no corresponde."
    elif fingerprint_matches is False:
        reason = (
            "La firma y los archivos son validos, pero la clave que firmo este paquete NO es la "
            "huella esperada - el paquete es internamente consistente, pero no viene de quien se "
            "esperaba (o la huella de confianza esta mal copiada)."
        )
    elif tampered_files or missing_files:
        reason = "La firma del manifiesto es valida, pero uno o mas archivos de evidencia no coinciden con su hash declarado."
    else:
        reason = (
            "El paquete es autentico: la firma es valida y cada archivo coincide con su hash "
            f"declarado. Huella de la clave firmante: {signer_fingerprint}"
        )

    return PackageVerificationResult(
        valid=valid, signature_valid=signature_valid, tampered_files=tampered_files,
        missing_files=missing_files, reason=reason,
        signer_fingerprint=signer_fingerprint, fingerprint_matches=fingerprint_matches,
    )
