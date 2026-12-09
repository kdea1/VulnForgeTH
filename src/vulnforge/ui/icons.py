"""Iconos propios de VulnForge: SVG de trazo dibujados para este
proyecto (no copiados de ningun set de iconos de terceros), renderizados
en tiempo de ejecucion con QtSvg. Asi no hace falta distribuir archivos
de imagen sueltos ni preocuparse por licencias de iconos ajenos.

Cada icono es solo el contenido de un <svg viewBox="0 0 24 24">; el
color del trazo se inyecta al renderizar, para poder generar la version
normal (gris) y la seleccionada (blanca) del mismo dibujo.
"""
from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QImage, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from vulnforge.ui.theme import BRAND_CYAN, BRAND_VIOLET

_NAV_ICON_BODIES: dict[str, str] = {
    "dashboard": (
        '<rect x="3" y="3" width="8" height="10" rx="2"/><rect x="13" y="3" width="8" height="6" rx="2"/>'
        '<rect x="13" y="11" width="8" height="10" rx="2"/><rect x="3" y="15" width="8" height="6" rx="2"/>'
    ),
    "projects": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "proxy": (
        '<path d="M2 12h6"/><path d="M16 12h6"/><path d="M19 9l3 3-3 3"/>'
        '<path d="M12 4l6 3v5c0 3.5-2.6 6.2-6 7-3.4-.8-6-3.5-6-7V7z"/>'
    ),
    "history": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "repeater": (
        '<path d="M4 12a8 8 0 0 1 14-5.3"/><path d="M18 3v4h-4"/>'
        '<path d="M20 12a8 8 0 0 1-14 5.3"/><path d="M6 21v-4h4"/>'
    ),
    "intruder": (
        '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/>'
        '<path d="M12 1v4M12 19v4M1 12h4M19 12h4"/>'
    ),
    "crawler": (
        '<circle cx="5" cy="5" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="12" cy="12" r="2.5"/>'
        '<circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/>'
        '<path d="M6.5 6.5l3.7 3.7M17.5 6.5l-3.7 3.7M6.5 17.5l3.7-3.7M17.5 17.5l-3.7-3.7"/>'
    ),
    "api": (
        '<path d="M8 4c-2 0-3 1-3 3v2c0 1.5-1 2.5-2 3 1 .5 2 1.5 2 3v2c0 2 1 3 3 3"/>'
        '<path d="M16 4c2 0 3 1 3 3v2c0 1.5 1 2.5 2 3-1 .5-2 1.5-2 3v2c0 2-1 3-3 3"/>'
        '<path d="M10 15l4-6"/>'
    ),
    "auth": '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3M21 12v2"/>',
    "vulns": (
        '<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/>'
        '<path d="M12 8v5"/><path d="M12 16.5v.5"/>'
    ),
    "reports": '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><path d="M9 12h6M9 16h6"/>',
    "extensions": (
        '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/>'
        '<rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M17.5 14v7M14 17.5h7"/>'
    ),
    "recon": (
        '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/>'
        '<path d="M12 12l6-6"/><circle cx="12" cy="12" r="1"/>'
    ),
}

# Logo en 3D: una gema hexagonal de "forja" con una V (de VulnForgeTH) en
# relieve y una chispa. El volumen se construye SIN filtros (QtSvg solo
# implementa SVG Tiny 1.2, que no tiene desenfoque): un bisel de 6 caras
# iluminadas desde arriba-izquierda (lado cian claro, lado morado en
# sombra), una cara interior hundida con degradado radial, la V con su
# sombra desplazada + brillo especular, un halo en la chispa y una sombra
# de apoyo debajo de la gema.
_LOGO_SVG = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<defs>
<radialGradient id="ground" cx="0.5" cy="0.5" r="0.5">
<stop offset="0" stop-color="#000000" stop-opacity="0.55"/>
<stop offset="1" stop-color="#000000" stop-opacity="0"/>
</radialGradient>
<linearGradient id="fTL" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#a5f3fc"/><stop offset="1" stop-color="#67e8f9"/></linearGradient>
<linearGradient id="fTR" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#e9d5ff"/><stop offset="1" stop-color="#c084fc"/></linearGradient>
<linearGradient id="fR" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="{BRAND_VIOLET}"/><stop offset="1" stop-color="#7e22ce"/></linearGradient>
<linearGradient id="fBR" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#6b21a8"/><stop offset="1" stop-color="#3b0764"/></linearGradient>
<linearGradient id="fBL" x1="1" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#155e75"/><stop offset="1" stop-color="#083344"/></linearGradient>
<linearGradient id="fL" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#22d3ee"/><stop offset="1" stop-color="#0e7490"/></linearGradient>
<radialGradient id="face" cx="0.35" cy="0.3" r="0.85">
<stop offset="0" stop-color="#2a2150"/><stop offset="0.6" stop-color="#140f2e"/>
<stop offset="1" stop-color="#07060f"/></radialGradient>
<linearGradient id="vg" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#67e8f9"/><stop offset="0.5" stop-color="{BRAND_CYAN}"/>
<stop offset="1" stop-color="{BRAND_VIOLET}"/></linearGradient>
<radialGradient id="glow" cx="0.5" cy="0.5" r="0.5">
<stop offset="0" stop-color="#ffffff" stop-opacity="0.95"/>
<stop offset="0.35" stop-color="{BRAND_CYAN}" stop-opacity="0.7"/>
<stop offset="1" stop-color="{BRAND_CYAN}" stop-opacity="0"/></radialGradient>
</defs>
<ellipse cx="32" cy="59.5" rx="22" ry="3.6" fill="url(#ground)"/>
<path d="M32 4 55.38 17.5 48.45 21.5 32 12z" fill="url(#fTR)"/>
<path d="M55.38 17.5 55.38 44.5 48.45 40.5 48.45 21.5z" fill="url(#fR)"/>
<path d="M55.38 44.5 32 58 32 50 48.45 40.5z" fill="url(#fBR)"/>
<path d="M32 58 8.62 44.5 15.55 40.5 32 50z" fill="url(#fBL)"/>
<path d="M8.62 44.5 8.62 17.5 15.55 21.5 15.55 40.5z" fill="url(#fL)"/>
<path d="M8.62 17.5 32 4 32 12 15.55 21.5z" fill="url(#fTL)"/>
<path d="M32 4 55.38 17.5 55.38 44.5 32 58 8.62 44.5 8.62 17.5z" fill="none"
 stroke="#ffffff" stroke-opacity="0.25" stroke-width="0.8" stroke-linejoin="round"/>
<path d="M32 12 48.45 21.5 48.45 40.5 32 50 15.55 40.5 15.55 21.5z" fill="url(#face)"/>
<path d="M32 12 48.45 21.5 48.45 40.5 32 50 15.55 40.5 15.55 21.5z" fill="none"
 stroke="#000000" stroke-opacity="0.6" stroke-width="1"/>
<path d="M22.6 25.6l10.4 18 10.4-18" fill="none" stroke="#000000" stroke-opacity="0.65"
 stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M21.5 24l10.5 18.2 10.5-18.2" fill="none" stroke="url(#vg)"
 stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M21.2 23.4l10.5 18.2 10.5-18.2" fill="none" stroke="#ffffff" stroke-opacity="0.45"
 stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>
<circle cx="32" cy="18.2" r="5.5" fill="url(#glow)"/>
<circle cx="32" cy="18.2" r="2.2" fill="#ffffff"/>
</svg>"""


def _render_svg(svg: str, size: int) -> QImage:
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    return image


def _stroke_svg(body: str, color: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
        f'stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
        f"{body}</svg>"
    )


def nav_icon(name: str, normal_color: str = "#8b90a8", selected_color: str = "#ffffff", size: int = 40) -> QIcon:
    """Icono de la barra lateral, con su version para el estado
    seleccionado (QIcon.Mode.Selected), que las vistas de lista usan
    automaticamente cuando la fila esta activa."""
    body = _NAV_ICON_BODIES[name]
    icon = QIcon()
    icon.addPixmap(QPixmap.fromImage(_render_svg(_stroke_svg(body, normal_color), size)), QIcon.Mode.Normal)
    icon.addPixmap(QPixmap.fromImage(_render_svg(_stroke_svg(body, selected_color), size)), QIcon.Mode.Selected)
    return icon


def logo_pixmap(size: int) -> QPixmap:
    return QPixmap.fromImage(_render_svg(_LOGO_SVG, size))


def logo_image(size: int) -> QImage:
    return _render_svg(_LOGO_SVG, size)


def app_icon() -> QIcon:
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(logo_pixmap(size))
    return icon


NAV_ICON_NAMES = tuple(_NAV_ICON_BODIES)
