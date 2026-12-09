"""Autoridad certificadora (CA) local para la interceptacion HTTPS (MITM).

La CA se genera una sola vez en el primer uso, se guarda en
``~/.vulnforge/ca/`` y NUNCA se instala automaticamente en el almacen de
confianza del sistema o del navegador: `export_ca_certificate()` solo
copia el certificado publico a donde el usuario indique, y
`INSTALL_INSTRUCTIONS` explica como instalarlo y retirarlo manualmente.

Para cada host que el proxy intercepta se genera (y se cachea en disco)
un certificado "hoja" firmado por esta CA, valido solo para ese hostname,
igual que hacen mitmproxy/Burp/ZAP.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import stat
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CA_DIR = Path.home() / ".vulnforge" / "ca"
CA_CERT_PATH = CA_DIR / "vulnforge_ca_cert.pem"
CA_KEY_PATH = CA_DIR / "vulnforge_ca_key.pem"
LEAF_CACHE_DIR = CA_DIR / "leafs"

CA_VALIDITY_DAYS = 3650
LEAF_VALIDITY_DAYS = 365

INSTALL_INSTRUCTIONS = """\
Instalacion manual del certificado de VulnForgeTH (NO se instala solo):

Windows:
  1. Doble clic en el archivo .pem/.crt exportado.
  2. "Instalar certificado" -> "Usuario actual" (o "Equipo local" si lo autoriza
     el administrador) -> "Colocar todos los certificados en el siguiente
     almacen" -> "Entidades de certificacion raiz de confianza".
  3. Confirmar.

Firefox (almacen propio, no usa el del sistema):
  Configuracion -> Privacidad y seguridad -> Certificados -> Ver certificados
  -> Autoridades -> Importar -> seleccionar el archivo -> marcar
  "Confiar en esta CA para identificar sitios web".

Para retirar la confianza: elimina el certificado del almacen
correspondiente (Administrador de certificados de Windows / almacen de
Firefox). Retira el certificado cuando termines de usar el proxy en un
equipo que no sea exclusivamente tuyo.

NUNCA instales este certificado en un dispositivo que no te pertenezca o
que no este explicitamente autorizado para esta auditoria.
"""


def _restrict_permissions(path: Path) -> None:
    """Restringe el acceso al archivo lo mejor que permite la plataforma."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        # En Windows chmod no aplica ACLs reales; es un best-effort.
        pass


class CertificateAuthority:
    """Genera/carga la CA local y emite certificados hoja por host."""

    def __init__(self, ca_dir: Path = CA_DIR):
        self.ca_dir = ca_dir
        self.ca_cert_path = ca_dir / "vulnforge_ca_cert.pem"
        self.ca_key_path = ca_dir / "vulnforge_ca_key.pem"
        self.leaf_cache_dir = ca_dir / "leafs"
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        self.leaf_cache_dir.mkdir(parents=True, exist_ok=True)

        self._ca_cert: x509.Certificate | None = None
        self._ca_key: rsa.RSAPrivateKey | None = None
        self._load_or_create_ca()

    # ------------------------------------------------------------------
    # CA raiz
    # ------------------------------------------------------------------
    def _load_or_create_ca(self) -> None:
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            self._ca_key = serialization.load_pem_private_key(
                self.ca_key_path.read_bytes(), password=None
            )
            self._ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            return

        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "VulnForgeTH Local CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VulnForgeTH"),
            ]
        )
        now = _dt.datetime.now(_dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(days=1))
            .not_valid_after(now + _dt.timedelta(days=CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .sign(key, hashes.SHA256())
        )

        self.ca_key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        _restrict_permissions(self.ca_key_path)

        self._ca_key = key
        self._ca_cert = cert

    def export_ca_certificate(self, destination: Path) -> Path:
        """Copia SOLO el certificado publico de la CA a `destination`.

        Nunca exporta la clave privada. El usuario debe instalar el
        archivo manualmente siguiendo INSTALL_INSTRUCTIONS.
        """
        destination.write_bytes(self.ca_cert_path.read_bytes())
        return destination

    # ------------------------------------------------------------------
    # Certificados hoja (por host, firmados por la CA)
    # ------------------------------------------------------------------
    def get_leaf_cert_paths(self, hostname: str) -> tuple[Path, Path]:
        """Devuelve (cert_path, key_path) para `hostname`, generandolos
        y cacheandolos en disco si es la primera vez que se pide ese host.
        """
        safe_name = hostname.replace("*", "_wildcard_")
        cert_path = self.leaf_cache_dir / f"{safe_name}.crt.pem"
        key_path = self.leaf_cache_dir / f"{safe_name}.key.pem"
        if cert_path.exists() and key_path.exists():
            return cert_path, key_path

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        now = _dt.datetime.now(_dt.timezone.utc)

        try:
            san = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(hostname))])
        except ValueError:
            san = x509.SubjectAlternativeName([x509.DNSName(hostname)])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(days=1))
            .not_valid_after(now + _dt.timedelta(days=LEAF_VALIDITY_DAYS))
            .add_extension(san, critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(self._ca_key, hashes.SHA256())
        )

        key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        _restrict_permissions(key_path)

        return cert_path, key_path
