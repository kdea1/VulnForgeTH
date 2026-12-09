"""Logica del asistente de primer proyecto (sin Qt, con pruebas).

El asistente existe porque arrancar un proyecto "a mano" exigia saber
tres cosas por separado: crear el proyecto, agregar una regla de alcance
ALLOW (sin ella el ScopeManager bloquea TODO, por diseno) y marcar el
modo laboratorio si el objetivo es local (si no, loopback/IPs privadas
quedan bloqueadas). Aca se resuelve eso a partir de lo que el usuario
escribe, incluso si pega una URL completa en vez de un host.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

from vulnforge.core.models import ScopeRuleType


class InvalidTarget(ValueError):
    """Lo ingresado no se puede interpretar como un host."""


def normalize_target(text: str) -> str:
    """'https://App.Ejemplo.com:8443/login?x=1' -> 'app.ejemplo.com'.
    Acepta tambien un host suelto, con o sin puerto, o un patron *.dominio."""
    raw = (text or "").strip()
    if not raw:
        raise InvalidTarget("Escribe el host o la URL del objetivo autorizado.")
    wildcard = raw.startswith("*.")
    candidate = raw[2:] if wildcard else raw
    if "://" not in candidate:
        candidate = "http://" + candidate
    host = urlsplit(candidate).hostname or ""
    host = host.strip(".").lower()
    if not host or " " in host or "." not in host and host != "localhost" and not _is_ip(host):
        raise InvalidTarget(f"'{raw}' no parece un host valido (ej: app.ejemplo.com o 192.168.1.10).")
    return f"*.{host}" if wildcard else host


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def looks_like_local_target(host: str) -> bool:
    """True si el objetivo es localhost/loopback/red privada: en ese caso
    el proyecto necesita el modo laboratorio para poder probarlo."""
    bare = host[2:] if host.startswith("*.") else host
    if bare == "localhost" or bare.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(bare)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private or addr.is_link_local


def suggested_scope_patterns(host: str, include_subdomains: bool) -> list[str]:
    """Patrones ALLOW a crear. Con subdominios se agrega el dominio base y
    '*.dominio' (el comodin solo no cubre el dominio base). Para una IP o
    localhost no tiene sentido hablar de subdominios."""
    if host.startswith("*."):
        return [host[2:], host]
    if include_subdomains and not _is_ip(host) and host != "localhost":
        return [host, f"*.{host}"]
    return [host]


@dataclass
class ProjectPlan:
    name: str
    host: str
    scope_patterns: list[str]
    lab_mode: bool


def build_plan(name: str, target: str, include_subdomains: bool, lab_mode: bool) -> ProjectPlan:
    clean_name = (name or "").strip()
    if not clean_name:
        raise ValueError("Escribe un nombre para el proyecto.")
    host = normalize_target(target)
    return ProjectPlan(
        name=clean_name, host=host,
        scope_patterns=suggested_scope_patterns(host, include_subdomains), lab_mode=lab_mode,
    )


def create_project_from_plan(project_manager, plan: ProjectPlan):
    """Crea el proyecto y sus reglas ALLOW. Devuelve el OpenProject abierto."""
    project = project_manager.create_project(plan.name, allow_private_targets=plan.lab_mode)
    for pattern in plan.scope_patterns:
        project.add_scope_rule(pattern, ScopeRuleType.ALLOW, note="Creada por el asistente de primer proyecto")
    return project
