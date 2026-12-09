"""Genera assets/vulnforge.ico (icono del ejecutable de Windows) a partir
del logo SVG de la app (vulnforge.ui.icons), en varios tamanos.

El .ico se arma a mano: cabecera ICONDIR + una entrada por tamano, cada
una con su imagen en PNG (formato aceptado por Windows desde Vista). Asi
no hace falta ninguna dependencia extra de imagenes.

Uso (desde la raiz del repo):
    .venv\\Scripts\\python.exe tools\\generate_icon.py
"""
from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QBuffer, QIODevice  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from vulnforge.ui.icons import logo_image  # noqa: E402

SIZES = (16, 24, 32, 48, 64, 128, 256)


def _png_bytes(size: int) -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    logo_image(size).save(buffer, "PNG")
    return bytes(buffer.data())


def build_ico(sizes=SIZES) -> bytes:
    images = [(size, _png_bytes(size)) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = len(header) + 16 * len(images)
    entries, blobs = b"", b""
    for size, png in images:
        dim = 0 if size >= 256 else size  # 0 significa 256 en el formato ICO
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        blobs += png
        offset += len(png)
    return header + entries + blobs


def main() -> None:
    _app = QApplication.instance() or QApplication([])
    out = ROOT / "assets" / "vulnforge.ico"
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(build_ico())
    print(f"Icono generado: {out} ({out.stat().st_size} bytes, tamanos {SIZES})")


if __name__ == "__main__":
    main()
