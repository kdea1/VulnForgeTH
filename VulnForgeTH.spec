# -*- mode: python ; coding: utf-8 -*-
"""Especificacion de PyInstaller para empaquetar VulnForgeTH como
un ejecutable de escritorio standalone para Windows (Fase 14).

Construir con:
    .venv\\Scripts\\pyinstaller.exe VulnForgeTH.spec --noconfirm

El resultado queda en dist/VulnForgeTH/ (el .exe mas su carpeta
_internal/ con las dependencias; hay que distribuir la carpeta
completa, no solo el .exe suelto). Verificado manualmente: el
ejecutable abre la ventana principal, inicializa ~/.vulnforge/ y se
mantiene estable.
"""

a = Analysis(
    ["src/vulnforge/main.py"],
    pathex=["src"],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="VulnForgeTH",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    # Generado desde el logo SVG de la app con tools/generate_icon.py.
    icon="assets/vulnforge.ico",
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="VulnForgeTH",
)
