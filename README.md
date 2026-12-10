# VulnForgeTH

Plataforma modular de auditoria de seguridad de aplicaciones web y API:
interceptar, analizar, modificar, probar y documentar trafico HTTP desde
una sola interfaz de escritorio.

**Version Pro y descargas oficiales:** https://cyberforge-os.org/vulnforgeth

Si el proyecto te resulta util, **dale una estrella** (boton **Star** arriba a la derecha): ayuda a que mas personas lo encuentren.

> **Uso autorizado unicamente.** Esta herramienta esta pensada para
> pentesting con autorizacion explicita, laboratorios de practica propios
> (DVWA, Juice Shop, etc.) e investigacion de seguridad defensiva. El
> `ScopeManager` bloquea por defecto cualquier objetivo que no este
> explicitamente autorizado en el proyecto, y bloquea siempre los
> endpoints de metadata en la nube.

## Capturas

![Dashboard de VulnForgeTH](docs/screenshots/dashboard.png)

![Proxy HTTP/HTTPS de VulnForgeTH](docs/screenshots/proxy.png)

## Probar la app contra un laboratorio real

`lab/vulnerable_lab_server.py` es un servidor local intencionalmente
vulnerable (sin dependencias nuevas) para ejercitar cada modulo contra
un objetivo real en tu propia maquina. Ver [docs/LAB.md](docs/LAB.md).

## Estado actual: v1.0.0 - las 14 fases del roadmap implementadas

Implementado y probado:
- Gestion de proyectos (crear, abrir, listar) persistidos en SQLite.
- Gestion de alcance (reglas ALLOW/DENY, deny-by-default, bloqueo de
  redes privadas/loopback salvo modo laboratorio).
- Cliente HTTP asincrono con el chequeo de alcance obligatorio.
- Historial de solicitudes HTTP.
- Repeater: editar y reenviar una solicitud HTTP manualmente, ver la
  respuesta, copiar como cURL.
- Dashboard con metricas basicas del proyecto activo.
- **Proxy HTTP/HTTPS con interceptacion** (Fase 2): CA local generada
  bajo demanda (nunca se instala sola), MITM TLS real via `CONNECT`,
  reglas de interceptacion (pausar/ignorar por host/ruta/metodo), cola de
  solicitudes pausadas editables (Forward/Drop), y alcance aplicado antes
  de reenviar cualquier solicitud al objetivo real.
- **Repeater avanzado** (Fase 3): pestanas multiples independientes,
  duplicar pestana, historial de envios por pestana, y un comparador de
  respuestas que cruza dos envios (de cualquier pestana) mostrando
  diferencias de estado, tamano, tiempo, encabezados y cuerpo.
- **Crawler y mapa de superficie de ataque** (Fase 4): descubre
  paginas, formularios (con sus campos) y endpoints heuristicos en JS,
  lee `robots.txt`/`sitemap.xml` de forma controlada, deduplica por URL
  y por contenido (hash), respeta profundidad/paginas/tiempo maximos, y
  nunca contacta nada fuera del alcance del proyecto. Lo descubierto se
  persiste y se muestra como un arbol navegable con detalle por nodo.
- **Escaner pasivo** (Fase 5): analiza el historial HTTP ya registrado
  (sin enviar nada nuevo) buscando encabezados de seguridad ausentes,
  cookies mal configuradas, CORS potencialmente inseguro, divulgacion
  de informacion y contenido mixto HTTP/HTTPS. Cada hallazgo separa
  severidad, confianza y evidencia, y el re-escaneo es idempotente.
- **Escaner activo** (Fase 6, ampliado despues): envia solicitudes de
  prueba no destructivas para SQL Injection (error-based + booleana
  ciega), XSS reflejado, manipulacion de ID (heuristica de una sola
  identidad, no-IDOR-confirmado), SSRF y XXE (ambos confirmados contra
  un listener local propio, solo en modo laboratorio), Path Traversal
  (indicador de archivo de sistema), Command Injection (deteccion
  ciega basada en tiempo) y SSTI (expresion matematica evaluada). Por
  defecto solo escanea metodos idempotentes (GET/HEAD); todo pasa por
  un chequeo de alcance y un presupuesto de solicitudes antes de
  enviarse.
- **Intruder** (Fase 7): detecta posiciones (query/form/JSON),
  permite asignarles listas de payloads propias o diccionarios
  integrados, y ejecuta sniper/pitchfork/cluster_bomb con control de
  concurrencia, limite de velocidad opcional, un presupuesto maximo de
  solicitudes (limite duro, antes de enviar nada) y cancelacion
  inmediata. Resultados en vivo, ordenables por estado/longitud/tiempo
  para detectar anomalias.
- **API Security** (Fase 8): importa especificaciones OpenAPI 3.x/
  Swagger 2.0 (JSON o YAML), valida antes de guardar, y compara el
  spec contra el historial HTTP real para detectar endpoints
  documentados-y-probados, documentados-sin-probar, y **usados pero no
  documentados** (rutas "sombra"). Ademas: deteccion de claves JSON
  sensibles expuestas en respuestas REST, y deteccion/introspeccion de
  endpoints GraphQL (introspeccion habilitada se reporta siempre como
  informativo, nunca como vulnerabilidad confirmada).
- **Autenticacion** (Fase 9): perfiles de usuario/rol (cookie/bearer/
  basic/encabezado personalizado), siempre mostrados redactados en la
  UI; verificacion de si una sesion sigue viva; y un **comparador de
  permisos real**: envia la misma solicitud exacta con dos identidades
  distintas y, si una obtiene acceso y la otra es rechazada (401/403),
  genera un hallazgo de alta confianza - la confirmacion real de IDOR/
  BOLA que las fases anteriores (con una sola identidad) solo podian
  dejar como potencial.
- **Centro de evidencias** (Fase 10): estado editable por hallazgo
  (nuevo/confirmado/falso positivo/ignorado) con notas del analista, y
  agrupacion de duplicados por regla (misma regla disparando en
  decenas de rutas se ve como una fila, no como decenas).
- **Informes** (Fase 11): exporta a HTML, PDF, JSON o CSV, con una
  segunda pasada de redaccion de secretos sobre el texto libre de la
  evidencia (cookies, tokens, claves) antes de que salga del programa.
  Comparador de escaneos: correlaciona hallazgos entre dos informes
  por un identificador estable (no el id de base de datos) y clasifica
  en nuevos/corregidos/persistentes/cambios de severidad.
- **Extensiones** (Fase 12): reglas personalizadas 100% declarativas
  (sin ejecucion de codigo arbitrario posible): coincidencia por
  encabezado ausente/presente o por regex sobre encabezado/cuerpo,
  validadas estrictamente antes de guardarse, con su propio motor
  independiente del escaner pasivo integrado.
- **Recon: TLS/JS/DNS** (Fase 13): TLS Analyzer (certificado vencido/
  por vencer/no confiable/autofirmado/protocolo obsoleto), analisis de
  JavaScript (secretos heuristicos, nunca confirmados por diseno), y
  consultas DNS controladas (A/AAAA/MX/NS/TXT/CNAME) sobre un dominio
  ya autorizado.
- **Empaquetado** (Fase 14): `VulnForgeTH.spec` compila un
  ejecutable de escritorio standalone para Windows con PyInstaller
  (ver [docs/PACKAGING.md](docs/PACKAGING.md)), verificado
  manualmente abriendo de verdad. Incluye ademas una revision de
  seguridad del propio codigo (bandit: 0 hallazgos medios/altos) y de
  las dependencias (`pip-audit`: 0 vulnerabilidades conocidas tras
  actualizar `cryptography` y `pytest`, que tenian CVEs reales).

Ver [docs/ROADMAP.md](docs/ROADMAP.md) para el detalle completo fase por fase y
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) para el detalle tecnico.

## Instalacion

```bash
python -m venv .venv
./.venv/Scripts/python.exe -m pip install -r requirements.txt
```

## Ejecutar la aplicacion

```bash
./.venv/Scripts/python.exe -m vulnforge.main
```

(Requiere que `src/` este en el `PYTHONPATH`; con `pyproject.toml` ya
configurado, tambien puedes instalar en modo editable: `pip install -e .`)

## Instalacion en Linux (Debian / Ubuntu)

Requiere Python 3.10 o superior.

```bash
sudo apt update
sudo apt install -y git python3-venv libxcb-cursor0 libegl1 libgl1 libxkbcommon-x11-0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-xinerama0 libxcb-shape0 libfontconfig1 libdbus-1-3
git clone https://github.com/kdea1/VulnForgeTH.git
cd VulnForgeTH
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
PYTHONPATH=src ./.venv/bin/python -m vulnforge.main
```

Para volver a abrirla, entra en la carpeta `VulnForgeTH` y repite el ultimo comando.

Probado en Debian 13 (Python 3.13) sobre WSL, sin sesion grafica real: la
aplicacion arranca, pero no se ha revisado en un escritorio Linux. La
programacion automatica del monitoreo desde la interfaz solo existe en Windows.

## Ejecutar las pruebas

```bash
./.venv/Scripts/python.exe -m pytest tests/ -v
```

## Empaquetar como ejecutable (Windows)

```bash
./.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
./.venv/Scripts/pyinstaller.exe VulnForgeTH.spec --noconfirm
```

Ver [docs/PACKAGING.md](docs/PACKAGING.md) para el detalle y la
verificacion manual de que el `.exe` resultante abre de verdad.

## Licencias y dependencias

- **PySide6** (LGPL) - interfaz de escritorio.
- **httpx** (BSD) - cliente HTTP asincrono.
- **SQLAlchemy** (MIT) - persistencia.
- **cryptography** (Apache-2.0/BSD) - CA local y certificados (Fase 2).
- **PyYAML** (MIT) - parseo de especificaciones OpenAPI/Swagger en YAML.
- **reportlab** (BSD) - generacion de informes en PDF.
- **dnspython** (ISC) - consultas DNS (Fase 13).
- **pytest / pytest-asyncio** (MIT) - pruebas automatizadas.
- **PyInstaller** (GPL-2.0-with-bootloader-exception, solo para
  empaquetar - no se distribuye con la app en ejecucion) - solo en
  `requirements-dev.txt`.

Todas revisadas con `pip-audit` antes de cada fase que las introdujo;
sin vulnerabilidades conocidas pendientes al cierre de la Fase 14.

**Sobre la licencia de este proyecto**: VulnForgeTH no tiene
todavia una licencia de distribucion propia asignada (ver limitaciones
de la Fase 14 en el ROADMAP) - es una decision de negocio pendiente
del autor, no un descuido.

## Apoya el proyecto

Si VulnForgeTH te resulta util, dale una estrella al repositorio (boton **Star**
arriba a la derecha): ayuda a que mas personas lo encuentren.

## Licencia

VulnForgeTH se distribuye bajo la **PolyForm Shield License 1.0.0** (ver
[`LICENSE`](LICENSE)). Resumen no vinculante: puedes usar, estudiar,
modificar y compartir el codigo para cualquier fin, incluido el trabajo con
clientes, **excepto** para ofrecer un producto que compita con VulnForgeTH.
Las funciones Pro se activan con una clave de licencia; el texto de la
licencia es lo que rige, no este resumen.

Descargas y version Pro: https://cyberforge-os.org/vulnforgeth
