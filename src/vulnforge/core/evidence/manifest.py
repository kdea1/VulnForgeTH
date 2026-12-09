"""Manifiesto de un paquete de evidencia verificable: un hash SHA-256
por cada archivo del paquete (solicitud/respuesta original, capturas de
pantalla, informe PDF), mas los metadatos del hallazgo que explican de
donde salio cada uno. Serializado de forma deterministica (claves
ordenadas) para que firmar/verificar el manifiesto de produzca el mismo
resultado sin importar el orden en que Python arme el diccionario.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field

from vulnforge import __version__ as _APP_VERSION


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class EvidenceFileEntry:
    path: str  # ruta DENTRO del paquete (ej. "evidencia/42/captura_1.png")
    sha256: str
    description: str


@dataclass
class ManifestFindingEntry:
    finding_id: int
    rule_id: str
    title: str
    severity: str
    confidence: str
    url: str
    method: str
    engine: str
    files: list[EvidenceFileEntry] = field(default_factory=list)


def build_manifest(
    project_name: str, generated_at_iso: str, entries: list[ManifestFindingEntry],
) -> dict:
    return {
        "vulnforgeth_version": _APP_VERSION,
        "project_name": project_name,
        "generated_at": generated_at_iso,
        # asdict (no un dict literal a mano) para que agregar un campo a
        # ManifestFindingEntry/EvidenceFileEntry quede en el manifiesto sin
        # tener que recordar listarlo tambien aca.
        "findings": [asdict(e) for e in entries],
    }


def serialize_manifest(manifest: dict) -> bytes:
    """Serializacion CANONICA (claves ordenadas, sin espacios extra): el
    mismo manifiesto SIEMPRE produce los mismos bytes, sin importar en
    que orden Python construyo el diccionario - imprescindible para que
    firmar y despues re-verificar comparen exactamente lo mismo."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
