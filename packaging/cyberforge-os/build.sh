#!/usr/bin/env bash
# Construye el .deb de VulnForgeTH para CyberForge OS (Debian 13, amd64).
#
# VulnForgeTH es una herramienta PROPIA del autor de CyberForge OS (no existe
# en ningun repo publico). Mismo patron que packaging/recipes/osinth/build.sh
# de la distro: se copia SOLO una lista explicita de archivos (nunca la carpeta
# entera) y las dependencias van en un venv propio dentro del paquete.
#
# QUE ENTRA:   el paquete Python `vulnforge` (src/vulnforge) y el corpus de
#              validacion (validation_corpus/, lo usa `vulnforgeth-cli validate`).
# QUE NO ENTRA: tools/ (ahi vive el generador de claves de licencia), tests/,
#              docs/, dist/, build/, .venv/, cualquier .pem o clave privada,
#              requirements-dev.txt, pytest y playwright.
#
# Esta receta SE NIEGA a construir si detecta algo sensible en lo que copio
# (generador de claves, .pem, clave privada, el secreto de licencias viejo) o
# si falta la clave PUBLICA de licencias embebida en la app.
#
# Uso:  bash build.sh <ruta-fuente-vulnforgeth> <output_dir>
#   ej.: bash build.sh /mnt/e/ThalvexorVuln ~/cyberforge-artifacts/deb-out

set -euo pipefail

SRC_DIR="${1:?uso: build.sh <ruta-fuente-vulnforgeth> <output_dir>}"
OUT_DIR="${2:?uso: build.sh <ruta-fuente-vulnforgeth> <output_dir>}"
RECIPE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_NAME="vulnforgeth"
ARCH="amd64"

if [ ! -f "$SRC_DIR/src/vulnforge/__init__.py" ]; then
  echo "ERROR: no parece la fuente de VulnForgeTH (falta src/vulnforge/__init__.py): $SRC_DIR" >&2
  exit 1
fi

# tr -d '\r': el archivo puede tener fin de linea de Windows.
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$SRC_DIR/src/vulnforge/__init__.py" | tr -d '\r')"
if [ -z "$VERSION" ]; then
  echo "ERROR: no pude leer __version__ de src/vulnforge/__init__.py" >&2
  exit 1
fi

BUILD_ROOT="$(mktemp -d)"
trap 'chmod -R u+w "$BUILD_ROOT" 2>/dev/null; rm -rf "$BUILD_ROOT"' EXIT

PKG_ROOT="$BUILD_ROOT/pkgroot"
INSTALL_DIR="$PKG_ROOT/opt/vulnforgeth"
mkdir -p "$INSTALL_DIR" "$PKG_ROOT/DEBIAN" "$PKG_ROOT/usr/bin" \
         "$PKG_ROOT/usr/share/applications" "$PKG_ROOT/usr/share/pixmaps"

echo "==> VulnForgeTH ${VERSION}: copiando el codigo (lista explicita)"
cp -r "$SRC_DIR/src/vulnforge" "$INSTALL_DIR/vulnforge"
if [ -d "$SRC_DIR/validation_corpus" ]; then
  cp -r "$SRC_DIR/validation_corpus" "$INSTALL_DIR/validation_corpus"
fi
if [ -f "$SRC_DIR/CHANGELOG.md" ]; then
  cp "$SRC_DIR/CHANGELOG.md" "$INSTALL_DIR/CHANGELOG.md"
fi
find "$INSTALL_DIR" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$INSTALL_DIR" -name '*.pyc' -delete

echo "==> Verificando que no se cuele nada sensible"
if find "$INSTALL_DIR" \( -iname '*generate_license*' -o -iname '*.pem' -o -iname 'private_key*' -o -name '.env' \) | grep -q .; then
  echo "ERROR: hay archivos sensibles dentro de lo que se iba a empaquetar:" >&2
  find "$INSTALL_DIR" \( -iname '*generate_license*' -o -iname '*.pem' -o -iname 'private_key*' -o -name '.env' \) >&2
  exit 1
fi
if grep -rq "_LICENSE_SECRET" "$INSTALL_DIR/vulnforge"; then
  echo "ERROR: el codigo todavia contiene el secreto de licencias del esquema viejo (HMAC)." >&2
  exit 1
fi
if ! grep -Eq '^_LICENSE_PUBLIC_KEY_B64 = "[A-Za-z0-9+/=]{40,}"' "$INSTALL_DIR/vulnforge/core/licensing/license_key.py"; then
  echo "ERROR: falta la clave PUBLICA de licencias embebida en license_key.py." >&2
  exit 1
fi

echo "==> Creando venv propio e instalando dependencias (puede tardar)"
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install -q --upgrade pip
# Solo dependencias de EJECUCION: sin pytest* (pruebas) ni playwright (opcional:
# trae un driver de ~100 MB; el crawler con navegador real avisa en el panel si
# falta, no falla).
tr -d '\r' < "$SRC_DIR/requirements.txt" \
  | grep -viE '^[[:space:]]*(#|$|pytest|playwright)' > "$BUILD_ROOT/requirements-runtime.txt"
"$INSTALL_DIR/.venv/bin/pip" install -q -r "$BUILD_ROOT/requirements-runtime.txt"

echo "==> Recortando partes de Qt que la app no usa (WebEngine, 3D, QML, traducciones)"
# La app usa solo QtCore/Gui/Widgets/Svg/Charts. PySide6 trae ademas WebEngine y
# otros modulos que pesan cientos de MB y nunca se cargan.
QT_DIR="$(echo "$INSTALL_DIR"/.venv/lib/python3*/site-packages/PySide6)"
BEFORE_MB="$(du -sm "$QT_DIR" | cut -f1)"
rm -rf "$QT_DIR"/Qt/qml "$QT_DIR"/Qt/translations "$QT_DIR"/Qt/resources "$QT_DIR"/Qt/libexec
rm -rf "$QT_DIR"/include "$QT_DIR"/typesystems "$QT_DIR"/glue "$QT_DIR"/scripts
rm -f  "$QT_DIR"/*.pyi
rm -f  "$QT_DIR"/Qt/lib/libQt6WebEngine* "$QT_DIR"/Qt/lib/libQt63D* "$QT_DIR"/Qt/lib/libQt6Quick3D*
rm -f  "$QT_DIR"/QtWebEngine*.so "$QT_DIR"/Qt3D*.so "$QT_DIR"/QtQuick3D*.so
AFTER_MB="$(du -sm "$QT_DIR" | cut -f1)"
echo "    PySide6: ${BEFORE_MB} MB -> ${AFTER_MB} MB"

echo "==> Precompilando el codigo (/opt es de solo lectura para el usuario)"
"$INSTALL_DIR/.venv/bin/python" -m compileall -q "$INSTALL_DIR/vulnforge"

# Lanzadores. `cd` no hace falta: VulnForgeTH guarda sus datos en
# ~/.vulnforge (el home del usuario), no junto al programa.
cat > "$PKG_ROOT/usr/bin/vulnforgeth" <<'WRAP'
#!/bin/sh
export PYTHONPATH="/opt/vulnforgeth:$PYTHONPATH"
exec /opt/vulnforgeth/.venv/bin/python -m vulnforge.main "$@"
WRAP
cat > "$PKG_ROOT/usr/bin/vulnforgeth-cli" <<'WRAP'
#!/bin/sh
# Modo linea de comandos: scan, ci-gate, validate, validate-live, etc.
export PYTHONPATH="/opt/vulnforgeth:$PYTHONPATH"
exec /opt/vulnforgeth/.venv/bin/python -m vulnforge.cli "$@"
WRAP
chmod +x "$PKG_ROOT/usr/bin/vulnforgeth" "$PKG_ROOT/usr/bin/vulnforgeth-cli"

cp "$RECIPE_DIR/vulnforgeth.desktop" "$PKG_ROOT/usr/share/applications/vulnforgeth.desktop"
cp "$RECIPE_DIR/vulnforgeth.png"     "$PKG_ROOT/usr/share/pixmaps/vulnforgeth.png"

chmod -R a+rX "$PKG_ROOT"

INSTALLED_KB="$(du -sk "$PKG_ROOT" | cut -f1)"
cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: CyberForge Tools <tools@cyberforge.local>
Section: utils
Priority: optional
Installed-Size: ${INSTALLED_KB}
Depends: python3 (>= 3.11), libxcb-cursor0, libegl1, libgl1, libxkbcommon-x11-0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-render-util0, libxcb-xinerama0, libxcb-shape0, libfontconfig1, libdbus-1-3
Description: Auditoria de seguridad web con evidencia reproducible
 VulnForgeTH: escaner pasivo y activo, cadenas de ataque entre subdominios,
 evidencia firmada y un motor de validacion que mide precision y falsos
 positivos. Herramienta propia del autor de CyberForge OS, empaquetada con
 sus dependencias en un venv propio. Comandos: vulnforgeth (interfaz grafica)
 y vulnforgeth-cli (linea de comandos).
EOF

DEB_FILE="$OUT_DIR/${PKG_NAME}_${VERSION}_${ARCH}.deb"
mkdir -p "$OUT_DIR"
dpkg-deb -Zxz -z3 --build --root-owner-group "$PKG_ROOT" "$DEB_FILE"
echo "==> Paquete generado: ${DEB_FILE}"
