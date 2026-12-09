"""Herramienta INTERNA para emitir claves de licencia Pro de VulnForgeTH.
NUNCA se distribuye con la app (no esta en VulnForgeTH.spec, no va en el
zip portable ni en el instalador).

Firma con una clave PRIVADA Ed25519 que vive solo en la maquina de quien
emite las licencias. La app lleva unicamente la clave publica, asi que
nadie con una copia de la app puede fabricar claves.

Uso:
    python tools/generate_license_key.py --init
        Crea el par de claves (UNA sola vez). Guarda la privada fuera del
        repo y muestra la clave publica para pegar en
        src/vulnforge/core/licensing/license_key.py. No sobrescribe una
        privada existente.
    python tools/generate_license_key.py --show-public
        Muestra la clave publica de la privada guardada (para comprobar
        que coincide con la embebida en la app).
    python tools/generate_license_key.py "Nombre del cliente"
    python tools/generate_license_key.py "Nombre del cliente" --days 365

La clave privada se busca en --private-key, o en la variable de entorno
VULNFORGE_LICENSE_PRIVATE_KEY, o en
~/.vulnforge_license_signing/private_key.pem.

HACE UNA COPIA DE SEGURIDAD de ese archivo (gestor de contrasenas, disco
cifrado): si se pierde no se pueden emitir mas claves, y si se filtra
cualquiera puede emitirlas. No lo subas a git, a OneDrive ni a un zip.
"""
from __future__ import annotations

import argparse
import base64
import os
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, "src")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vulnforge.core.licensing.license_key import generate_license_key  # noqa: E402

DEFAULT_PRIVATE_KEY = Path.home() / ".vulnforge_license_signing" / "private_key.pem"


def _private_key_path(cli_value: str | None) -> Path:
    if cli_value:
        return Path(cli_value)
    from_env = os.environ.get("VULNFORGE_LICENSE_PRIVATE_KEY")
    return Path(from_env) if from_env else DEFAULT_PRIVATE_KEY


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    if not path.is_file():
        sys.exit(
            f"No encuentro la clave privada en {path}.\n"
            "Si todavia no la creaste, corre: python tools/generate_license_key.py --init"
        )
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        sys.exit(f"{path} no es una clave privada Ed25519.")
    return key


def _public_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("licensee", nargs="?", help="Nombre de la persona/empresa a quien se le emite la licencia")
parser.add_argument("--days", type=int, default=0, help="Dias de vigencia (0 = sin vencimiento, por defecto)")
parser.add_argument("--private-key", default=None, help="Ruta de la clave privada (PEM)")
parser.add_argument("--init", action="store_true", help="Crear el par de claves (una sola vez)")
parser.add_argument("--show-public", action="store_true", help="Mostrar la clave publica de la privada guardada")
args = parser.parse_args()

path = _private_key_path(args.private_key)

if args.init:
    if path.exists():
        sys.exit(f"Ya existe una clave privada en {path}. No la sobrescribo (invalidaria todas las claves emitidas).")
    path.parent.mkdir(parents=True, exist_ok=True)
    new_key = Ed25519PrivateKey.generate()
    path.write_bytes(
        new_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    try:
        os.chmod(path, 0o600)  # en Windows casi no tiene efecto; en Linux/Mac deja el archivo solo para vos
    except OSError:
        pass
    print(f"Clave privada creada en: {path}", file=sys.stderr)
    print("HACE UNA COPIA DE SEGURIDAD de ese archivo y no lo compartas.", file=sys.stderr)
    print("Clave publica (pegala en _LICENSE_PUBLIC_KEY_B64 de license_key.py):", file=sys.stderr)
    print(_public_b64(new_key))
    sys.exit(0)

private_key = _load_private_key(path)

if args.show_public:
    print(_public_b64(private_key))
    sys.exit(0)

if not args.licensee:
    parser.error("falta el nombre del cliente (o usa --init / --show-public)")

expires = None
if args.days > 0:
    expires = (date.today() + timedelta(days=args.days)).isoformat()

print(generate_license_key(args.licensee, expires, private_key=private_key))
if expires:
    print(f"(vence: {expires})", file=sys.stderr)
else:
    print("(sin vencimiento)", file=sys.stderr)
