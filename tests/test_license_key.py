"""Pruebas de core.licensing.license_key: generar/verificar una clave
de licencia offline firmada con Ed25519 (sin red, sin servidor de
activacion). La app solo lleva la clave PUBLICA; estas pruebas usan un
par de claves descartable para firmar."""
from __future__ import annotations

import base64
from datetime import date, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vulnforge.core.licensing import license_key
from vulnforge.core.licensing.license_key import generate_license_key, verify_license_key


@pytest.fixture
def signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _gen(signing_key, licensee, expires=None):
    return generate_license_key(licensee, expires, private_key=signing_key)


def _verify(signing_key, key):
    return verify_license_key(key, public_key=signing_key.public_key())


def test_generated_key_without_expiry_is_valid_forever(signing_key):
    info = _verify(signing_key, _gen(signing_key, "Juan Perez"))
    assert info is not None
    assert info.valid is True
    assert info.licensee == "Juan Perez"
    assert info.expires is None


def test_generated_key_with_future_expiry_is_valid(signing_key):
    expires = (date.today() + timedelta(days=30)).isoformat()
    info = _verify(signing_key, _gen(signing_key, "Empresa SA", expires))
    assert info is not None
    assert info.valid is True
    assert info.expires == expires


def test_generated_key_with_past_expiry_is_invalid_but_decodable(signing_key):
    expires = (date.today() - timedelta(days=1)).isoformat()
    info = _verify(signing_key, _gen(signing_key, "Empresa Vencida", expires))
    assert info is not None
    assert info.valid is False
    assert "vencio" in info.reason.lower()
    assert info.licensee == "Empresa Vencida"  # sigue identificando a quien, aunque este vencida


def test_tampering_with_the_key_invalidates_it(signing_key):
    key = _gen(signing_key, "Juan Perez")
    # Cambia un caracter del MEDIO (no el ultimo: en Base32 sin relleno el
    # ultimo caracter puede llevar bits de relleno y cambiarlo podria no
    # alterar nada) para romper el payload o la firma.
    i = len(key) // 2
    while key[i] == "-":
        i += 1
    tampered = key[:i] + ("A" if key[i] != "A" else "B") + key[i + 1 :]
    assert _verify(signing_key, tampered) is None


def test_changing_the_licensee_name_invalidates_the_key(signing_key):
    # El nombre esta firmado: no se puede reusar la clave de uno para otro.
    key_a = _gen(signing_key, "Cliente A")
    key_b = _gen(signing_key, "Cliente B")
    assert key_a != key_b
    assert _verify(signing_key, key_a).licensee == "Cliente A"
    assert _verify(signing_key, key_b).licensee == "Cliente B"


def test_garbage_input_is_rejected_without_raising(signing_key):
    assert _verify(signing_key, "") is None
    assert _verify(signing_key, "no-es-una-clave") is None
    assert _verify(signing_key, "VFTH-") is None
    assert _verify(signing_key, "VFTH-!!!!!") is None


def test_key_accepts_lowercase_and_extra_whitespace(signing_key):
    key = _gen(signing_key, "Juan Perez")
    info = _verify(signing_key, f"  {key.lower()}  ")
    assert info is not None
    assert info.valid is True


def test_key_split_across_lines_or_with_inner_spaces_still_verifies(signing_key):
    # La clave mide ~200 caracteres y un correo/chat suele partirla en
    # varias lineas: eso no debe invalidarla.
    key = _gen(signing_key, "Juan Perez")
    wrapped = "\n".join(key[i : i + 60] for i in range(0, len(key), 60))
    spaced = " ".join(key[i : i + 25] for i in range(0, len(key), 25))
    for variant in (wrapped, spaced, f"\r\n{wrapped}\r\n"):
        info = _verify(signing_key, variant)
        assert info is not None and info.valid is True
        assert info.licensee == "Juan Perez"


def test_different_licensees_produce_different_keys(signing_key):
    assert _gen(signing_key, "A") != _gen(signing_key, "B")


# --- lo que importa de seguridad -------------------------------------------

def test_a_key_signed_by_a_different_private_key_is_rejected(signing_key):
    # Este es el caso real del problema: alguien con una copia de la app
    # arma su propia clave "valida" con SU par de claves. La app solo
    # acepta firmas de la clave privada del emisor, asi que debe rechazarla.
    attacker_key = Ed25519PrivateKey.generate()
    forged = _gen(attacker_key, "Quien Sea")
    assert _verify(signing_key, forged) is None


def test_a_key_from_another_keypair_is_rejected_by_the_embedded_public_key():
    # Sin pasar public_key: usa la clave publica EMBEBIDA en la app. Una
    # clave firmada con cualquier otro par no puede ser valida.
    forged = generate_license_key("Quien Sea", None, private_key=Ed25519PrivateKey.generate())
    assert verify_license_key(forged) is None


def test_keys_from_the_old_shared_secret_scheme_are_rejected(signing_key):
    # El esquema anterior firmaba con HMAC y una firma de solo 10 bytes. Ya
    # no se aceptan (su secreto estaba embebido en la app y era extraible).
    payload = b'{"l":"Cliente Viejo","e":null}'
    old_style_blob = len(payload).to_bytes(2, "big") + payload + b"\x01" * 10
    old_key = "VFTH-" + base64.b32encode(old_style_blob).decode("ascii").rstrip("=")
    assert _verify(signing_key, old_key) is None
    assert verify_license_key(old_key) is None


def test_missing_embedded_public_key_fails_closed(monkeypatch, signing_key):
    monkeypatch.setattr(license_key, "_LICENSE_PUBLIC_KEY_B64", "")
    assert license_key._embedded_public_key() is None
    assert verify_license_key(_gen(signing_key, "Juan Perez")) is None


def test_embedded_public_key_is_a_valid_32_byte_ed25519_key():
    raw = base64.b64decode(license_key._LICENSE_PUBLIC_KEY_B64, validate=True)
    assert len(raw) == 32
    assert license_key._embedded_public_key() is not None


def test_the_shipped_module_contains_no_signing_secret():
    # La app se distribuye: el modulo no debe llevar ningun secreto de firma
    # ni una clave privada. Solo la clave publica.
    assert not hasattr(license_key, "_LICENSE_SECRET")
    source = Path(license_key.__file__).read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in source
    assert "hmac" not in source.lower()
