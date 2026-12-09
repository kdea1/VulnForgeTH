"""Persistencia de la clave de licencia activada: un archivo de texto
simple fuera de cualquier proyecto (igual criterio que
`~/.vulnforge/branding.json`), porque la licencia es de la MAQUINA/
instalacion, no de un proyecto en particular.
"""
from __future__ import annotations

from pathlib import Path

from vulnforge.core.licensing.license_key import LicenseInfo, verify_license_key

DEFAULT_LICENSE_FILE = Path.home() / ".vulnforge" / "license.key"


def save_license_key(key: str, license_file: Path = DEFAULT_LICENSE_FILE) -> None:
    license_file.parent.mkdir(parents=True, exist_ok=True)
    # Se guarda en una sola linea: la clave mide ~200 caracteres y pudo
    # pegarse partida por un correo o un chat.
    license_file.write_text("".join(key.split()), encoding="utf-8")


def load_license_key(license_file: Path = DEFAULT_LICENSE_FILE) -> str | None:
    if not license_file.exists():
        return None
    text = license_file.read_text(encoding="utf-8").strip()
    return text or None


def clear_license_key(license_file: Path = DEFAULT_LICENSE_FILE) -> None:
    if license_file.exists():
        license_file.unlink()


def current_license_status(license_file: Path = DEFAULT_LICENSE_FILE) -> LicenseInfo:
    key = load_license_key(license_file)
    if not key:
        return LicenseInfo(valid=False, reason="Sin clave de licencia activada")
    info = verify_license_key(key)
    if info is None:
        return LicenseInfo(valid=False, reason="La clave guardada no es valida")
    return info


def is_pro_unlocked(license_file: Path = DEFAULT_LICENSE_FILE) -> bool:
    return current_license_status(license_file).valid
