"""Perfiles de escaneo activo con nombre, reusables entre proyectos.

Un perfil es una configuracion de `ActiveScanConfig` guardada con un
nombre, para no re-tildar las mismas opciones en cada proyecto. Se
guardan en ~/.vulnforge/scan_profiles.json (fuera de cualquier proyecto).

Hay tres presets integrados que no se pueden borrar ni sobrescribir; el
usuario puede crear los suyos encima.
"""
from __future__ import annotations

import json
from dataclasses import fields as dataclass_fields
from pathlib import Path

from vulnforge.core.database import DEFAULT_PROJECTS_DIR
from vulnforge.core.scanner.active.engine import ActiveScanConfig

# Campos de ActiveScanConfig que forman parte de un perfil (todos menos
# los de timeout de red, que no son parte de la "estrategia" de escaneo).
_PROFILE_FIELDS = [
    f.name for f in dataclass_fields(ActiveScanConfig)
    if f.name not in {"timeout_seconds", "ssrf_wait_seconds", "xxe_wait_seconds", "verify_upstream_tls"}
]

DEFAULT_PROFILES_PATH = DEFAULT_PROJECTS_DIR.parent / "scan_profiles.json"


def config_to_fields(config: ActiveScanConfig) -> dict:
    return {name: getattr(config, name) for name in _PROFILE_FIELDS}


def fields_to_config(data: dict) -> ActiveScanConfig:
    """Construye un ActiveScanConfig; ignora claves desconocidas y usa los
    valores por defecto para las que falten (robusto ante perfiles viejos)."""
    known = {k: v for k, v in (data or {}).items() if k in _PROFILE_FIELDS}
    return ActiveScanConfig(**known)


BUILTIN_PROFILES = {
    "Equilibrado (por defecto)": config_to_fields(ActiveScanConfig()),
    "Solo seguro (sin mutar, sin smuggling)": config_to_fields(
        ActiveScanConfig(include_mutating_methods=False, enable_http_smuggling=False)
    ),
    "Exhaustivo (POST/PUT + smuggling)": config_to_fields(
        ActiveScanConfig(include_mutating_methods=True, enable_http_smuggling=True, max_requests_per_transaction=80)
    ),
}


class ScanProfileStore:
    def __init__(self, path: Path = DEFAULT_PROFILES_PATH):
        self.path = path

    def _load_user(self) -> dict[str, dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def list_profiles(self) -> dict[str, dict]:
        """Presets integrados + perfiles del usuario (el usuario NO puede
        pisar un integrado: esos nombres se reservan)."""
        profiles = dict(BUILTIN_PROFILES)
        for name, fields in self._load_user().items():
            if name not in BUILTIN_PROFILES:
                profiles[name] = fields
        return profiles

    def names(self) -> list[str]:
        return list(self.list_profiles())

    def is_builtin(self, name: str) -> bool:
        return name in BUILTIN_PROFILES

    def get_config(self, name: str) -> ActiveScanConfig | None:
        fields = self.list_profiles().get(name)
        return fields_to_config(fields) if fields is not None else None

    def save_profile(self, name: str, config: ActiveScanConfig) -> None:
        name = name.strip()
        if not name:
            raise ValueError("El nombre del perfil no puede estar vacio.")
        if self.is_builtin(name):
            raise ValueError(f"'{name}' es un perfil integrado y no se puede sobrescribir.")
        user = self._load_user()
        user[name] = config_to_fields(config)
        self._write(user)

    def delete_profile(self, name: str) -> None:
        if self.is_builtin(name):
            raise ValueError(f"'{name}' es un perfil integrado y no se puede borrar.")
        user = self._load_user()
        if name in user:
            del user[name]
            self._write(user)

    def _write(self, user: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(user, indent=2, ensure_ascii=False), encoding="utf-8")
