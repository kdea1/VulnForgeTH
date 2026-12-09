"""Guarda las credenciales de integraciones (token de GitHub, API token
de Jira) cifradas en disco con Fernet (AES128-CBC + HMAC, de la libreria
`cryptography` que ya es dependencia del proyecto).

La clave de cifrado vive en un archivo aparte (~/.vulnforge/secret.key),
generado una sola vez. Esto protege las credenciales de quien abra el
archivo de configuracion con un editor de texto o lo copie sin querer a
otro lado (ej. un backup); NO es una boveda de secretos de nivel
empresarial ni protege contra alguien con acceso completo a la cuenta de
Windows del usuario (que de todas formas podria leer la clave del mismo
disco) - es la misma gama de proteccion que un gestor de contraseñas
local simple.
"""
from __future__ import annotations

import json
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from vulnforge.core.database import DEFAULT_PROJECTS_DIR

DEFAULT_KEY_PATH = DEFAULT_PROJECTS_DIR.parent / "secret.key"
DEFAULT_STORE_PATH = DEFAULT_PROJECTS_DIR.parent / "integrations.enc"


def _load_or_create_key(key_path: Path) -> bytes:
    if key_path.exists():
        return key_path.read_bytes()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    key_path.write_bytes(key)
    try:
        key_path.chmod(0o600)  # sin efecto en Windows, pero no hace dano intentarlo
    except OSError:
        pass
    return key


class CredentialStore:
    """Guarda un dict por nombre de integracion (ej. "github", "jira"),
    cada uno con sus propios campos (token, usuario, url base, etc.)."""

    def __init__(self, store_path: Path = DEFAULT_STORE_PATH, key_path: Path = DEFAULT_KEY_PATH):
        self.store_path = store_path
        self.key_path = key_path
        self._fernet = Fernet(_load_or_create_key(key_path))

    def _load(self) -> dict:
        if not self.store_path.exists():
            return {}
        try:
            decrypted = self._fernet.decrypt(self.store_path.read_bytes())
            data = json.loads(decrypted)
            return data if isinstance(data, dict) else {}
        except (InvalidToken, ValueError, OSError):
            return {}

    def _save(self, data: dict) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        encrypted = self._fernet.encrypt(json.dumps(data).encode("utf-8"))
        self.store_path.write_bytes(encrypted)

    def get(self, name: str) -> dict | None:
        return self._load().get(name)

    def set(self, name: str, fields: dict) -> None:
        data = self._load()
        data[name] = fields
        self._save(data)

    def delete(self, name: str) -> None:
        data = self._load()
        if name in data:
            del data[name]
            self._save(data)

    def names(self) -> list[str]:
        return list(self._load())
