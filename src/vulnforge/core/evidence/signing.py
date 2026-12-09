"""Firma digital de paquetes de evidencia verificable (Evidence
Integrity Engine): un par de claves RSA propio de esta instalacion,
generado una sola vez y reutilizado para firmar cada paquete exportado.

Honestidad tecnica explicita (mismo criterio que `core.licensing`): esto
es firma e INTEGRIDAD verificable (demuestra que el manifiesto no
cambio un solo byte desde que se firmo), no una identidad respaldada
por una autoridad certificadora externa - es auto-firmado, como el
certificado CA que ya genera el Proxy para interceptar TLS. Quien
reciba el paquete puede verificar que no fue alterado despues de
exportarse (la clave publica viaja DENTRO del paquete), pero no hay
forma de probar de forma independiente que la clave privada pertenece
a quien dice haberlo firmado - eso requeriria una PKI real.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DEFAULT_PRIVATE_KEY_FILE = Path.home() / ".vulnforge" / "evidence_signing_key.pem"


def _generate_keypair() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def ensure_signing_private_key(private_key_file: Path = DEFAULT_PRIVATE_KEY_FILE) -> rsa.RSAPrivateKey:
    """Carga la clave privada de firma de esta instalacion, generandola
    la primera vez que se necesita. La MISMA clave se reutiliza en todos
    los paquetes exportados despues, para que los destinatarios puedan
    reconocer paquetes firmados por la misma instalacion (comparando la
    clave publica incluida)."""
    if private_key_file.exists():
        return serialization.load_pem_private_key(private_key_file.read_bytes(), password=None)

    private_key = _generate_keypair()
    private_key_file.parent.mkdir(parents=True, exist_ok=True)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_key_file.write_bytes(pem)
    return private_key


def public_key_pem(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def current_installation_fingerprint(private_key_file: Path = DEFAULT_PRIVATE_KEY_FILE) -> str:
    """Huella de la clave publica de ESTA instalacion (generandola si
    todavia no existe) - lo que el analista comparte de antemano, fuera
    de banda, para que quien reciba un paquete despues pueda confirmar
    que vino de verdad de esta instalacion y no de una clave cualquiera
    auto-generada por un impostor."""
    private_key = ensure_signing_private_key(private_key_file)
    return public_key_fingerprint(public_key_pem(private_key))


def public_key_fingerprint(public_key_pem_bytes: bytes) -> str:
    """SHA-256 de la clave publica, en hexadecimal, separado cada 4
    caracteres para que un humano lo compare a simple vista (ej.
    "a1b2:c3d4:...") - el mismo formato que usan las huellas de
    certificados TLS. Esta huella es lo que permite establecer
    confianza FUERA de banda (el analista la comparte de antemano por
    un canal de confianza, ej. en persona o por un chat ya verificado):
    sin eso, cualquiera puede generar su propia clave y auto-firmar un
    paquete falso que "verifica" perfectamente contra si mismo (ver la
    limitacion explicita en el docstring del modulo)."""
    digest = hashlib.sha256(public_key_pem_bytes).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def sign_bytes(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())


def verify_signature(public_key_pem_bytes: bytes, data: bytes, signature: bytes) -> bool:
    try:
        public_key = serialization.load_pem_public_key(public_key_pem_bytes)
        public_key.verify(
            signature, data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256(),
        )
        return True
    except Exception:
        return False
