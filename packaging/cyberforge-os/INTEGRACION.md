# Integrar VulnForgeTH en CyberForge OS

Kit para sumar VulnForgeTH a la distro como herramienta propia, igual que
OSINTH: paquete `.deb` propio, publicado en el repo APT, catalogado en el
gestor, con entrada de menú y preinstalado en la ISO.

## Qué hay en esta carpeta

| Archivo | Para qué sirve | Dónde va en la distro |
|---|---|---|
| `vulnforgeth_1.1.0_amd64.deb` | El paquete ya construido y probado | Se publica con `packaging/apt-repo/publish.sh` |
| `build.sh` | Receta para reconstruirlo (mismo patrón que la de OSINTH) | `packaging/recipes/vulnforgeth/build.sh` |
| `vulnforgeth.desktop`, `vulnforgeth.png` | Entrada de aplicación e ícono (la receta los empaqueta) | Junto a `build.sh`, misma carpeta |
| `vulnforgeth.yaml` | Manifiesto de catálogo (validado con el cargador de la distro) | `tools-index/manifests/web-pentesting/vulnforgeth.yaml` |
| `0286-install-vulnforgeth.hook.chroot` | Lo instala en la ISO al construirla | `build/core-iso/config/hooks/live/` (ejecutable, fin de línea LF) |

## Qué se probó (2026-12-09, Debian 13 en WSL, Python 3.13)

- Instalación con `apt-get install ./vulnforgeth_1.1.0_amd64.deb`: resuelve solo las dependencias del sistema.
- Como **usuario normal** (no root): `vulnforgeth-cli validate` contra el corpus dio 33 casos, 24 reglas, 100 % de precisión y recall, igual que en Windows.
- La interfaz gráfica (`vulnforgeth`) arranca y se mantiene estable 20 s en modo sin pantalla.
- Una clave Pro emitida en Windows se verifica en Linux con la clave pública del paquete, y desbloquea Pro.
- Las tres funciones Pro (monitoreo continuo, informes con marca propia y tickets a GitHub/Jira) quedan bloqueadas sin licencia. En Linux se comprobó la de tickets: el botón "Crear ticket" está deshabilitado sin licencia y habilitado con ella.
- El paquete no contiene el generador de claves, claves privadas ni el secreto de licencias del esquema viejo (la receta se niega a construir si los detecta).
- Desinstalación limpia.

**No se probó:** una sesión gráfica real (X11/Openbox), ni dentro de la ISO construida.

## Pasos

### 1. Receta
Copiá `build.sh`, `vulnforgeth.desktop` y `vulnforgeth.png` a `packaging/recipes/vulnforgeth/`.
Para reconstruir el `.deb` (en el WSL o cualquier Debian 13):

```bash
bash packaging/recipes/vulnforgeth/build.sh /ruta/a/VulnForgeTH ~/cyberforge-artifacts/deb-out
```

### 2. `packaging/release-all.sh`
Agregá este bloque después del de `osinth` y antes de `if [ ${#built[@]} -eq 0 ]`:

```bash
echo
echo "=== vulnforgeth ==="
VULNFORGETH_SRC="${CYBERFORGE_VULNFORGETH_SRC:-}"
if [ -n "$VULNFORGETH_SRC" ] && [ -d "$VULNFORGETH_SRC" ]; then
  if bash "$SCRIPT_DIR/recipes/vulnforgeth/build.sh" "$VULNFORGETH_SRC" "$OUT_DIR"; then
    deb="$(ls -t "$OUT_DIR"/vulnforgeth_*.deb 2>/dev/null | head -1 || true)"
    if [ -n "$deb" ]; then
      built+=("$deb")
    fi
  else
    echo "AVISO: el build de vulnforgeth fallo -- se omite, no se publica nada de esta receta." >&2
  fi
else
  echo "Se omite: \$CYBERFORGE_VULNFORGETH_SRC no apunta a una carpeta real en este entorno."
fi
```

### 3. Publicar en el repo APT
Dos caminos:

```bash
# a) publicar el .deb que ya esta construido
bash packaging/apt-repo/publish.sh vulnforgeth_1.1.0_amd64.deb

# b) reconstruir y publicar todo
CYBERFORGE_VULNFORGETH_SRC=/ruta/a/VulnForgeTH bash packaging/release-all.sh
```

### 4. Catálogo
- Copiá `vulnforgeth.yaml` a `tools-index/manifests/web-pentesting/`.
- Sumá `- vulnforgeth` a `tools-index/profiles/web-pentesting.yaml`, `bug-bounty.yaml` y `everything.yaml`.
- Con eso funciona `cyberforge install vulnforgeth`.

### 5. Menú
En `manager/cyberforge/menu_data.py`, dentro de `GENERAL_APPS`, después de la línea de HT Forge:

```python
("VulnForgeTH", "vulnforgeth", "/usr/share/pixmaps/vulnforgeth.png"),
```

### 6. ISO
Copiá `0286-install-vulnforgeth.hook.chroot` a `build/core-iso/config/hooks/live/` y dale permiso de ejecución. Tiene que correr después del de OSINTH (por eso el 0286). Es no fatal: si el repo no responde durante el build, la ISO se construye igual y el servicio de primer arranque deja el repo listo.

### 7. Sitio (opcional)
Agregar una tarjeta en "Herramientas propias" de `site/herramientas.html`.

## Decisiones tuyas antes de publicar

1. **El repo APT es público.** `http://dl.hackingteamoficcial.uk/cyberforge-apt` responde sin autenticación (se verificó con consultas `HEAD`: el índice responde 200 y el `.deb` de OSINTH figura descargable). Publicar `vulnforgeth` ahí lo vuelve descargable por cualquiera, con el código Python en claro.
2. **Las funciones Pro viajan dentro del paquete.** Como el código está a la vista, quien lo edite puede saltarse la verificación de la licencia. Las claves ya no se pueden fabricar (clave pública), pero la comprobación sí se puede quitar. Si querés que Pro sea de pago, lo limpio es que la distro lleve una versión sin las funciones Pro.
3. **Licencia del manifiesto.** `vulnforgeth.yaml` dice `"Propietaria (gratuita; funciones Pro con licencia)"`; es un texto provisorio, la licencia real la definís vos.
4. **Monitoreo continuo.** La programación automática desde la interfaz usa el Programador de Tareas y solo existe en Windows. El comando `vulnforgeth-cli monitor` no tiene código atado a Windows (se leyó el código, **no se probó en Linux**) y habría que programarlo a mano con cron o un systemd timer.
5. **Playwright no viene incluido** (pesa unos 100 MB): el crawler con navegador real avisa en el panel si falta.
6. **Tamaño:** 115 MB de descarga y 442 MB instalado. PySide6 se recorta de 673 a 327 MB quitando WebEngine, 3D, QML y traducciones, que la app no usa.
