"""Pruebas de core.licensing.store: persistencia de la clave activada
en disco, aislada con un archivo temporal (nunca toca
~/.vulnforge/license.key real). La verificacion usa un par de claves
descartable: se reemplaza la clave publica embebida solo durante la
prueba."""
from __future__ import annotations

import base64
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vulnforge.core.licensing import license_key
from vulnforge.core.licensing.license_key import generate_license_key
from vulnforge.core.licensing.store import (
    clear_license_key,
    current_license_status,
    is_pro_unlocked,
    load_license_key,
    save_license_key,
)


@pytest.fixture(autouse=True)
def signing_key(monkeypatch) -> Ed25519PrivateKey:
    private = Ed25519PrivateKey.generate()
    public_b64 = base64.b64encode(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    monkeypatch.setattr(license_key, "_LICENSE_PUBLIC_KEY_B64", public_b64)
    return private


def test_no_file_means_not_unlocked(tmp_path: Path):
    license_file = tmp_path / "license.key"
    assert load_license_key(license_file) is None
    assert is_pro_unlocked(license_file) is False
    status = current_license_status(license_file)
    assert status.valid is False


def test_save_and_load_roundtrip(tmp_path: Path, signing_key):
    license_file = tmp_path / "license.key"
    key = generate_license_key("Juan Perez", private_key=signing_key)
    save_license_key(key, license_file)
    assert load_license_key(license_file) == key
    assert is_pro_unlocked(license_file) is True
    status = current_license_status(license_file)
    assert status.licensee == "Juan Perez"


def test_a_key_pasted_across_several_lines_is_saved_in_one_line_and_unlocks(tmp_path: Path, signing_key):
    license_file = tmp_path / "license.key"
    key = generate_license_key("Juan Perez", private_key=signing_key)
    pasted = "\n".join(key[i : i + 60] for i in range(0, len(key), 60))
    save_license_key(pasted, license_file)
    assert load_license_key(license_file) == key
    assert "\n" not in license_file.read_text(encoding="utf-8")
    assert is_pro_unlocked(license_file) is True


def test_invalid_key_on_disk_does_not_unlock(tmp_path: Path):
    license_file = tmp_path / "license.key"
    save_license_key("VFTH-no-es-valida", license_file)
    assert is_pro_unlocked(license_file) is False


def test_key_signed_by_someone_else_does_not_unlock(tmp_path: Path):
    # Una clave "valida" fabricada con otro par de claves no desbloquea Pro.
    license_file = tmp_path / "license.key"
    forged = generate_license_key("Quien Sea", private_key=Ed25519PrivateKey.generate())
    save_license_key(forged, license_file)
    assert is_pro_unlocked(license_file) is False


def test_clear_removes_the_file(tmp_path: Path, signing_key):
    license_file = tmp_path / "license.key"
    save_license_key(generate_license_key("Juan Perez", private_key=signing_key), license_file)
    assert license_file.exists()
    clear_license_key(license_file)
    assert not license_file.exists()
    assert is_pro_unlocked(license_file) is False
