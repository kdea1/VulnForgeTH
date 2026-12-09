"""Gestor de alcance (scope).

Toda solicitud que el motor HTTP, el futuro proxy, el crawler o el Intruder
quieran enviar debe pasar primero por ScopeManager.check(url). Si la URL
no esta explicitamente autorizada o apunta a una red privada/metadata sin
autorizacion explicita de laboratorio, la solicitud se bloquea.

Esta es la pieza central de seguridad del motor (seccion 16/22 de la spec):
ninguna otra capa debe poder saltarsela.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

from vulnforge.core.models import ScopeRule, ScopeRuleType

# Direcciones/hosts reservados para servicios de metadata en la nube.
# Bloqueados siempre, incluso en modo laboratorio, porque nunca son el
# objetivo legitimo de una auditoria de aplicacion web.
CLOUD_METADATA_HOSTS = {
    "169.254.169.254",  # AWS / GCP / Azure IMDS
    "metadata.google.internal",
}


class ScopeViolation(Exception):
    """Se lanza cuando una URL no esta autorizada para este proyecto."""


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str


class ScopeManager:
    def __init__(self, rules: list[ScopeRule], allow_private_targets: bool = False):
        self.rules = rules
        self.allow_private_targets = allow_private_targets

    @classmethod
    def from_project(cls, project) -> "ScopeManager":
        return cls(list(project.scope_rules), project.allow_private_targets)

    def _is_cloud_metadata(self, host: str) -> bool:
        return host in CLOUD_METADATA_HOSTS

    def _is_private_or_loopback(self, host: str) -> bool:
        try:
            # Si el host ya es una IP literal, se evalua directamente.
            addr = ipaddress.ip_address(host)
        except ValueError:
            # Resolucion DNS para detectar hosts que apuntan a redes internas.
            try:
                resolved = socket.gethostbyname(host)
                addr = ipaddress.ip_address(resolved)
            except (socket.gaierror, ValueError):
                return False
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved

    def _matches_host(self, pattern: str, host: str) -> bool:
        return fnmatch.fnmatch(host.lower(), pattern.lower())

    def check(self, url: str) -> ScopeDecision:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path or "/"

        if not host:
            return ScopeDecision(False, "URL invalida: no se pudo determinar el host.")

        return self.check_host(host, path)

    def check_host(self, host: str, path: str = "/") -> ScopeDecision:
        """Igual que `check(url)` pero toma un hostname ya extraido, para
        modulos que no trabajan con URLs HTTP (TLS Analyzer, DNS)."""
        if self._is_cloud_metadata(host):
            return ScopeDecision(
                False, f"'{host}' es un endpoint de metadata en la nube: bloqueado siempre."
            )

        if self._is_private_or_loopback(host) and not self.allow_private_targets:
            return ScopeDecision(
                False,
                f"'{host}' resuelve a una red privada/loopback. "
                "Activa 'allow_private_targets' en el proyecto solo para "
                "laboratorios locales autorizados.",
            )

        # Reglas DENY tienen prioridad: si alguna coincide, se bloquea.
        for rule in self.rules:
            if rule.rule_type == ScopeRuleType.DENY and self._matches_host(rule.host_pattern, host):
                if not rule.path_prefix or path.startswith(rule.path_prefix):
                    return ScopeDecision(False, f"Bloqueado por regla DENY: {rule.host_pattern}")

        # Si no hay ninguna regla ALLOW definida, no se permite nada (por diseño).
        allow_rules = [r for r in self.rules if r.rule_type == ScopeRuleType.ALLOW]
        if not allow_rules:
            return ScopeDecision(
                False, "El proyecto no tiene reglas de alcance (ALLOW) definidas todavia."
            )

        for rule in allow_rules:
            if self._matches_host(rule.host_pattern, host):
                if not rule.path_prefix or path.startswith(rule.path_prefix):
                    return ScopeDecision(True, f"Permitido por regla: {rule.host_pattern}")

        return ScopeDecision(False, f"'{host}' no coincide con ninguna regla ALLOW del proyecto.")

    def assert_allowed(self, url: str) -> None:
        decision = self.check(url)
        if not decision.allowed:
            raise ScopeViolation(decision.reason)
