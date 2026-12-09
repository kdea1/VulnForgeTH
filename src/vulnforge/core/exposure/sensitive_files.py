"""Deteccion de archivos sensibles expuestos (.git, .env, backups,
claves privadas, etc.) en la raiz de un host ya autorizado en el
alcance del proyecto.

Para evitar falsos positivos en aplicaciones SPA que devuelven 200 con
el MISMO contenido para cualquier ruta (fallback a index.html, o un
"catch-all" generico), cada candidato se compara contra una ruta de
CONTROL que seguro no existe (un nombre aleatorio unico generado en
cada corrida); si el candidato devuelve exactamente lo mismo que el
control (mismo status + mismos bytes), se descarta - el servidor esta
respondiendo igual a TODO, no exponiendo ese archivo en particular.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass

import httpx

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding
from vulnforge.core.scope_manager import ScopeManager

# (ruta, huella en bytes que confirma el archivo real -vacio = alcanza
# con el status 200 y diferir del control-, severidad, titulo corto)
_CANDIDATES: tuple[tuple[str, bytes, Severity, str], ...] = (
    ("/.git/HEAD", b"ref:", Severity.CRITICAL, "Repositorio Git expuesto (.git/HEAD)"),
    ("/.git/config", b"[core]", Severity.CRITICAL, "Configuracion de Git expuesta (.git/config)"),
    ("/.env", b"", Severity.CRITICAL, "Archivo .env expuesto (variables de entorno/credenciales)"),
    ("/wp-config.php.bak", b"DB_PASSWORD", Severity.CRITICAL, "Backup de wp-config.php con credenciales de base de datos"),
    ("/.svn/entries", b"", Severity.HIGH, "Metadatos de Subversion expuestos (.svn/entries)"),
    ("/docker-compose.yml", b"version", Severity.MEDIUM, "docker-compose.yml expuesto (arquitectura interna)"),
    ("/web.config", b"<configuration", Severity.MEDIUM, "web.config de IIS expuesto (configuracion interna)"),
    ("/backup.sql", b"CREATE TABLE", Severity.CRITICAL, "Volcado de base de datos SQL expuesto"),
    ("/.aws/credentials", b"aws_access_key_id", Severity.CRITICAL, "Credenciales de AWS expuestas (.aws/credentials)"),
    ("/id_rsa", b"PRIVATE KEY", Severity.CRITICAL, "Clave privada SSH expuesta (id_rsa)"),
)


@dataclass
class SensitiveFileCandidate:
    path: str
    title: str


def check_sensitive_files(
    base_url: str,
    scope_manager: ScopeManager,
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 10.0,
) -> list[Finding]:
    decision = scope_manager.check(base_url)
    if not decision.allowed:
        return []

    base_url = base_url.rstrip("/")
    control_path = f"/vulnforge-control-{secrets.token_hex(8)}-no-deberia-existir"

    with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
        try:
            control_response = client.get(base_url + control_path)
            control_signature = (control_response.status_code, control_response.content)
        except httpx.HTTPError:
            control_signature = None

        findings: list[Finding] = []
        for path, fingerprint, severity, title in _CANDIDATES:
            try:
                response = client.get(base_url + path)
            except httpx.HTTPError:
                continue
            if response.status_code != 200:
                continue
            if control_signature is not None and (response.status_code, response.content) == control_signature:
                continue  # el servidor responde igual a TODO (fallback tipo SPA) - no es un hallazgo real
            if fingerprint and fingerprint not in response.content:
                continue

            findings.append(
                Finding(
                    rule_id="sensitive-file-exposed-" + path.strip("/").replace("/", "-").replace(".", ""),
                    title=title, category="sensitive-file-exposure", severity=severity.value,
                    confidence=ConfidenceLevel.HIGH_CONFIDENCE.value,
                    url=base_url + path, method="GET",
                    evidence=(
                        f"GET {path} devolvio {response.status_code} con contenido distinto al de una "
                        f"ruta de control inexistente; primeros bytes: {response.content[:200]!r}"
                    ),
                    description=f"{title}. Cualquiera que conozca o adivine esta ruta puede descargar el archivo directamente.",
                    recommendation=(
                        "Eliminar el archivo del servidor de produccion, o bloquear el acceso a nivel "
                        "de servidor web/proxy a esta ruta especifica."
                    ),
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                )
            )
        return findings
