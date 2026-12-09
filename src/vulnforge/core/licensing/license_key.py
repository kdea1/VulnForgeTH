"""Claves de licencia Pro: offline, sin servidor de activacion ni
conexion a internet. Una clave es un blob firmado con Ed25519 (firma de
clave PUBLICA): la app lleva embebida solo la clave publica, que sirve
para VERIFICAR una clave pero no para crear una nueva. La clave PRIVADA
que firma vive unicamente en la maquina de quien emite las licencias
(ver `tools/generate_license_key.py`, herramienta interna que NUNCA se
distribuye con la app) y no esta en el repo ni en ningun zip.

Por eso, aunque cualquiera pueda bajar la app y leer todo su codigo, no
puede fabricar claves validas: no tiene con que firmarlas. (Una version
anterior firmaba con un secreto compartido embebido en el programa, y
ese secreto era extraible de cualquier copia; este esquema lo reemplaza.)

Formato: `VFTH-XXXXX-XXXXX-...` (Base32, guiones solo para que sea mas
facil de leer/tipear - se ignoran al verificar). El payload codifica a
quien se le vendio la licencia y, opcionalmente, una fecha de
vencimiento (`YYYY-MM-DD`); sin fecha, la licencia no vence nunca. La
clave es larga (~200 caracteres) porque lleva una firma Ed25519 completa.

Limite honesto: esto impide FABRICAR claves, pero no impide que alguien
modifique el ejecutable para saltarse la verificacion (ningun esquema de
licencia de un programa que corre en la maquina del usuario lo evita).
Es una traba contra copiar/compartir claves sin pagarlas, no una
proteccion contra la ingenieria inversa.
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

# Clave PUBLICA de verificacion (32 bytes, base64). Es publica por
# diseno: no permite generar claves. Se obtiene con
# `python tools/generate_license_key.py --show-public`. Cambiarla
# invalida TODAS las claves emitidas con la privada anterior.
_LICENSE_PUBLIC_KEY_B64 = "uCaps4wViH3tvU2MP5zLHEeBKPSrRKPeOrSXA8YyQ7M="

_PREFIX = "VFTH-"
# Prefijo de dominio: la firma cubre estos bytes + el payload, para que
# una firma hecha para otra cosa con la misma clave no valga como licencia.
_DOMAIN = b"VulnForgeTH-license-v2\x00"
_SIGNATURE_BYTES = 64  # tamano fijo de una firma Ed25519


@dataclass
class LicenseInfo:
    valid: bool
    licensee: str = ""
    expires: str | None = None
    reason: str = ""


def _pack_payload(licensee: str, expires: str | None) -> bytes:
    return json.dumps({"l": licensee, "e": expires}, separators=(",", ":")).encode("utf-8")


def _embedded_public_key() -> Ed25519PublicKey | None:
    """La clave publica embebida, o None si falta o esta mal formada
    (en ese caso ninguna clave se acepta: falla cerrado)."""
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(_LICENSE_PUBLIC_KEY_B64, validate=True))
    except (ValueError, binascii.Error):
        return None


def generate_license_key(licensee: str, expires: str | None = None, *, private_key: Ed25519PrivateKey) -> str:
    """Genera una clave nueva firmandola con `private_key`. La app misma
    nunca llama a esto (no tiene la clave privada); lo usa solo
    `tools/generate_license_key.py`."""
    payload = _pack_payload(licensee, expires)
    signature = private_key.sign(_DOMAIN + payload)
    blob = len(payload).to_bytes(2, "big") + payload + signature
    encoded = base64.b32encode(blob).decode("ascii").rstrip("=")
    grouped = "-".join(encoded[i : i + 5] for i in range(0, len(encoded), 5))
    return f"{_PREFIX}{grouped}"


def verify_license_key(key: str, public_key: Ed25519PublicKey | None = None) -> LicenseInfo | None:
    """Verifica la firma y decodifica la clave. Devuelve None si el
    formato/firma no son validos en absoluto (nunca lanza excepcion por
    una clave mal escrita - el llamador solo necesita distinguir
    'invalida' de 'valida pero vencida'). `public_key` solo se pasa en
    pruebas; en la app se usa la clave publica embebida."""
    if not key:
        return None
    if public_key is None:
        public_key = _embedded_public_key()
        if public_key is None:
            return None

    # Se ignoran TODOS los espacios y saltos de linea (no solo los de los
    # bordes): la clave mide ~200 caracteres y un correo o un chat suele
    # partirla en varias lineas al copiarla. No afecta la seguridad: la
    # firma cubre el contenido, no los espacios.
    cleaned = "".join(key.split()).upper()
    if not cleaned.startswith(_PREFIX.upper()):
        return None
    encoded = cleaned[len(_PREFIX) :].replace("-", "")
    padding = "=" * (-len(encoded) % 8)
    try:
        blob = base64.b32decode(encoded + padding)
    except (binascii.Error, ValueError):
        return None
    if len(blob) < 2 + _SIGNATURE_BYTES:
        return None

    payload_length = int.from_bytes(blob[:2], "big")
    payload = blob[2 : 2 + payload_length]
    signature = blob[2 + payload_length :]
    if len(payload) != payload_length or len(signature) != _SIGNATURE_BYTES:
        return None

    try:
        public_key.verify(signature, _DOMAIN + payload)
    except InvalidSignature:
        return None

    try:
        data = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None

    licensee = str(data.get("l", ""))
    expires = data.get("e")

    if expires:
        try:
            expires_date = date.fromisoformat(expires)
        except ValueError:
            return None
        if date.today() > expires_date:
            return LicenseInfo(valid=False, licensee=licensee, expires=expires, reason="La licencia vencio")

    return LicenseInfo(valid=True, licensee=licensee, expires=expires)
