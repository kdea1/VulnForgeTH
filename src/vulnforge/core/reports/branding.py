"""Configuracion de marca (white-label) para los informes PDF: permite
a un analista o consultora que entrega el informe a SU PROPIO cliente
reemplazar el logo, nombre y color de acento de VulnForgeTH por los
suyos, sin tocar el motor de analisis ni los datos del hallazgo.

Se guarda como JSON en `~/.vulnforge/branding.json`, FUERA de
cualquier proyecto `.vfproj`: una consultora usa la misma marca en
todas sus auditorias, no una distinta por proyecto. Sin configurar
(todos los campos vacios), el PDF sigue usando la identidad visual de
VulnForgeTH tal cual - el white-label es estrictamente opt-in, nunca
un cambio de comportamiento por defecto.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from vulnforge.core.database import DEFAULT_PROJECTS_DIR

_BRANDING_FILE_NAME = "branding.json"


@dataclass
class ReportBranding:
    firm_name: str = ""
    logo_path: str = ""  # ruta a un PNG/JPG propio; vacio = logo de VulnForgeTH
    accent_color: str = ""  # color hex, ej. "#2563eb"; vacio = cian/violeta de VulnForgeTH
    footer_text: str = ""  # ej. "Confidencial - propiedad de Acme Security"; vacio = texto por defecto
    contact_email: str = ""

    @property
    def is_configured(self) -> bool:
        return bool(self.firm_name or self.logo_path or self.accent_color or self.footer_text)


def branding_file_path(base_dir: Path | None = None) -> Path:
    base = base_dir if base_dir is not None else DEFAULT_PROJECTS_DIR.parent
    return base / _BRANDING_FILE_NAME


def load_branding(base_dir: Path | None = None) -> ReportBranding:
    path = branding_file_path(base_dir)
    if not path.exists():
        return ReportBranding()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return ReportBranding()
    if not isinstance(data, dict):
        return ReportBranding()
    valid_keys = {f.name for f in fields(ReportBranding)}
    return ReportBranding(**{k: v for k, v in data.items() if k in valid_keys and isinstance(v, str)})


def save_branding(branding: ReportBranding, base_dir: Path | None = None) -> Path:
    path = branding_file_path(base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(branding), indent=2, ensure_ascii=False), encoding="utf-8")
    return path
