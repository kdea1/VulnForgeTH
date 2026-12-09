"""Pruebas de core.evidence.signing: firma/verificacion RSA offline
para el paquete de evidencia verificable."""
from __future__ import annotations

from pathlib import Path

from vulnforge.core.evidence.signing import (
    current_installation_fingerprint,
    ensure_signing_private_key,
    public_key_fingerprint,
    public_key_pem,
    sign_bytes,
    verify_signature,
)


def test_signature_verifies_with_the_matching_public_key(tmp_path: Path):
    key_file = tmp_path / "key.pem"
    private_key = ensure_signing_private_key(key_file)
    data = b"contenido del manifiesto"
    signature = sign_bytes(private_key, data)
    assert verify_signature(public_key_pem(private_key), data, signature) is True


def test_signature_fails_if_data_changes_by_one_byte(tmp_path: Path):
    key_file = tmp_path / "key.pem"
    private_key = ensure_signing_private_key(key_file)
    data = b"contenido del manifiesto"
    signature = sign_bytes(private_key, data)
    tampered = b"contenido del manifiesta"  # un caracter distinto
    assert verify_signature(public_key_pem(private_key), tampered, signature) is False


def test_signature_fails_with_a_different_public_key(tmp_path: Path):
    key_file_a = tmp_path / "key_a.pem"
    key_file_b = tmp_path / "key_b.pem"
    private_key_a = ensure_signing_private_key(key_file_a)
    private_key_b = ensure_signing_private_key(key_file_b)
    data = b"contenido del manifiesto"
    signature = sign_bytes(private_key_a, data)
    assert verify_signature(public_key_pem(private_key_b), data, signature) is False


def test_key_persists_across_calls(tmp_path: Path):
    key_file = tmp_path / "key.pem"
    first = ensure_signing_private_key(key_file)
    second = ensure_signing_private_key(key_file)
    assert public_key_pem(first) == public_key_pem(second)


def test_garbage_signature_does_not_raise(tmp_path: Path):
    key_file = tmp_path / "key.pem"
    private_key = ensure_signing_private_key(key_file)
    assert verify_signature(public_key_pem(private_key), b"data", b"no-es-una-firma-valida") is False


def test_fingerprint_is_stable_for_the_same_key(tmp_path: Path):
    key_file = tmp_path / "key.pem"
    private_key = ensure_signing_private_key(key_file)
    pem = public_key_pem(private_key)
    assert public_key_fingerprint(pem) == public_key_fingerprint(pem)


def test_fingerprint_differs_for_different_keys(tmp_path: Path):
    key_a = ensure_signing_private_key(tmp_path / "key_a.pem")
    key_b = ensure_signing_private_key(tmp_path / "key_b.pem")
    assert public_key_fingerprint(public_key_pem(key_a)) != public_key_fingerprint(public_key_pem(key_b))


def test_fingerprint_is_colon_separated_hex():
    fingerprint = public_key_fingerprint(b"cualquier cosa")
    assert ":" in fingerprint
    assert fingerprint.replace(":", "").isalnum()


def test_current_installation_fingerprint_matches_the_generated_key(tmp_path: Path):
    key_file = tmp_path / "key.pem"
    private_key = ensure_signing_private_key(key_file)
    expected = public_key_fingerprint(public_key_pem(private_key))
    assert current_installation_fingerprint(key_file) == expected
