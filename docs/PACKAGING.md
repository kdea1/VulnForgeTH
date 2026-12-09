# Empaquetado (Fase 14)

VulnForgeTH se puede distribuir como un ejecutable de escritorio
standalone para Windows (no requiere que el usuario final instale
Python ni las dependencias).

## Compilar

```bash
./.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
./.venv/Scripts/pyinstaller.exe VulnForgeTH.spec --noconfirm
```

El resultado queda en `dist/VulnForgeTH/`:
- `VulnForgeTH.exe`
- `_internal/` (todas las dependencias: PySide6, cryptography,
  reportlab, dnspython, PyYAML, SQLite, etc.)

**Hay que distribuir la carpeta completa**, no solo el `.exe` suelto -
el ejecutable necesita `_internal/` al lado para arrancar.

## Verificacion manual realizada

No alcanza con que `pyinstaller` termine sin errores ("compila" no es
lo mismo que "funciona" - mismo criterio que el resto del proyecto). Se
verifico ademas que el ejecutable compilado:
- Abre la ventana principal (titulo confirmado via
  `Get-Process | Select MainWindowTitle`).
- Se mantiene corriendo de forma estable (no crashea en los primeros
  segundos tras arrancar).
- Inicializa `~/.vulnforge/` (la carpeta de datos de proyectos) la
  primera vez que corre, igual que ejecutandolo desde el codigo fuente.

## Donde vive cada cosa en tiempo de ejecucion

- **Proyectos** (`.vfproj`, SQLite): `~/.vulnforge/projects/`
- **CA local y certificados hoja** (Fase 2): `~/.vulnforge/ca/`
- **Logs**: `~/.vulnforge/logs/`

Ninguno de estos directorios se empaqueta dentro del `.exe`: se crean
en la maquina del usuario la primera vez que la aplicacion corre, igual
que al ejecutar desde el codigo fuente. Desinstalar la aplicacion
(borrar `dist/VulnForgeTH/`) no borra estos datos.

## Instalador (Inno Setup)

Ademas de la carpeta portable, `installer/VulnForgeTH.iss` genera un
instalador `.exe` tradicional con Inno Setup: accesos directos (Menu
Inicio y, opcional, Escritorio), desinstalador registrado en "Agregar
o quitar programas", e instalacion **por usuario, sin pedir permisos
de administrador** (`PrivilegesRequired=lowest` - el usuario puede
elegir instalar para todos los usuarios en el dialogo si prefiere).

```bash
"%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" installer\VulnForgeTH.iss
```

El resultado queda en `installer/output/VulnForgeTH_Setup_v<version>.exe`
(no se versiona en git: `installer/output/` esta en `.gitignore`).
Requiere que `dist/VulnForgeTH/` ya este compilado (el paso anterior).

Desinstalar borra la carpeta de instalacion (`{app}`), pero **nunca**
toca `~/.vulnforge/` (proyectos, CA local, logs) - igual que la
version portable, esos datos quedan ahi hasta que el usuario decida
borrarlos el mismo.

Verificado de punta a punta con una instalacion y desinstalacion
silenciosas reales (`/VERYSILENT /SUPPRESSMSGBOXES`, no solo
"compilo sin errores"): el `.exe` instalado abre la ventana principal
de verdad, y el desinstalador lo borra por completo.

## Limitaciones conocidas

- Solo se probo la compilacion en Windows (el sistema operativo de
  desarrollo de este proyecto). PyInstaller soporta macOS/Linux, pero
  el `.spec` no se ajusto ni se probo para esas plataformas.
- Ni el `.exe` de la app ni el instalador estan firmados digitalmente
  (`codesign_identity`/firma Authenticode de PyInstaller, o un
  certificado de firma de codigo para el instalador) - eso exige
  comprar un certificado, es una decision de costo/negocio, no algo
  que se resuelva con mas codigo. Windows SmartScreen probablemente
  advierta al abrirlos la primera vez, como con cualquier
  ejecutable/instalador no firmado.
