# Changelog

Todas las versiones notables de VulnForgeTH. El formato sigue, a grandes
rasgos, [Keep a Changelog](https://keepachangelog.com/es/1.1.0/), y el
versionado es [SemVer](https://semver.org/lang/es/).

Cada version esta fijada con un tag de git (`vMAYOR.MENOR.PARCHE`) para
poder lanzarla como actualizacion cuando se quiera. La version en vivo la
define `src/vulnforge/__init__.py` (`__version__`), que es lo que muestran
la ventana principal, el "Acerca de" y los informes SARIF.

## [1.1.0] - 2026-12-09

### Cambiado
- **Crear tickets en GitHub/Jira pasa a ser una funcion Pro**, igual que el
  monitoreo continuo y los informes con marca propia. Sin una licencia valida el
  boton "Crear ticket" queda deshabilitado y explica por que; al activar la
  licencia se habilita en el momento. Configurar las credenciales de GitHub/Jira
  sigue siendo libre. Quien ya tiene la 1.0.3 conserva su copia tal como esta.
- La ventana "Licencia Pro" y el "Acerca de" mencionan los tickets como funcion
  Pro.

### Agregado
- Pruebas del bloqueo (`tests/test_ticket_pro_gate.py`): el boton se deshabilita
  sin licencia, se habilita al activarla, el handler no pide credenciales ni
  lanza el hilo sin licencia, y los handlers de "terminado/error" ya no
  reactivan a ciegas un boton bloqueado.
- Kit para integrar VulnForgeTH en CyberForge OS como paquete `.deb` propio
  (`packaging/cyberforge-os/`: receta, manifiesto, hook de la ISO, ver
  `INTEGRACION.md`). Probado en Debian 13.

## [1.0.3] - 2026-12-09

### Seguridad
- **Licencias Pro: firma con clave publica (Ed25519).** Hasta la 1.0.2 la clave
  Pro se verificaba con un secreto compartido que viajaba dentro del programa;
  como el zip gratuito es publico, cualquiera podia extraerlo y fabricar claves
  Pro validas. Ahora la app lleva solo la clave publica, que verifica pero no
  puede crear claves; la privada queda unicamente en la maquina de quien emite
  las licencias. Si la clave publica falta, la verificacion falla cerrada.
- **Las claves del esquema anterior ya no se aceptan.** No se habia emitido
  ninguna a clientes reales. Las claves nuevas miden ~200 caracteres.
- **Se recomienda no usar la 1.0.2:** su zip contiene el secreto del esquema
  viejo. Fue retirado del sitio.

### Cambiado
- `tools/generate_license_key.py` ahora firma con la clave privada local, y
  tiene `--init` (crear el par, una sola vez) y `--show-public`.

## [1.0.2] - 2026-12-09

### Corregido
- **XSS reflejado: la confianza ya no se sobre-afirma.** El chequeo activo
  marcaba `CONFIRMED` con solo ver el payload reflejado sin escapar en una
  respuesta HTML, pero una reflexion no prueba ejecucion de JavaScript (la
  regla no abre un navegador). Ahora el hallazgo sale como `HIGH_CONFIDENCE`,
  igual que el XSS almacenado, y la descripcion aclara que falta confirmar la
  ejecucion. `CONFIRMED` queda reservado para ejecucion demostrada.

## [1.0.1] - 2026-11-28

### Agregado
- **Cadenas de ataque cross-subdominio (same-site).** El motor de cadenas
  ahora puede combinar hallazgos de subdominios hermanos del mismo dominio
  registrable (eTLD+1), no solo del mismo host exacto. Dos patrones
  nuevos: subdomain-takeover -> robo/fijacion de sesion, y
  subdomain-takeover -> exfiltracion CORS credenciada. El grafo y la lista
  muestran los subdominios involucrados y la confianza de la cadena.
- **Harness de validacion de motores (reproducibilidad y falsos
  positivos).** Nuevo paquete `core/validation/`: corre los motores
  reales contra un ground-truth conocido y mide precision/recall por regla
  y globales.
  - Corpus offline etiquetado (`validation_corpus/passive/`): 33 casos /
    24 reglas / 10 familias (cookies, CORS, headers, info-disclosure,
    contenido mixto, listado de directorios, JWT, CSRF, deserializacion,
    ViewState). El motor pasivo da 100% precision/recall sobre el.
  - Fase 2 - objetivos vivos: corre el motor ACTIVO contra una app
    vulnerable real (Juice Shop/DVWA/VAmPI en Docker o cualquier
    base_url), reusando las mismas metricas.
  - CLI: `validate <corpus>` y `validate-live <objetivo>`, ambos con
    `--min-precision` / `--min-recall` para gatear un pipeline.

### Corregido
- **Business Logic:** diff por-respuesta en vez de un interruptor global
  para detectar rechazos dentro de un 2xx (antes una manipulacion
  rechazada se reportaba como aceptada); `"error": false`/`0` dejo de
  tomarse como rechazo; se declara que la linea base es una solicitud
  extra sin modificar.
- **Client-Side (DOM-XSS):** la correlacion fuente->sink se acota a la
  sentencia (antes cruzaba sentencias); `location` a secas dejo de contar
  como fuente (falso positivo con React); claves de web storage por
  palabra, no por substring.
- **CI gate:** nuevo `--min-confidence` para que una heuristica POTENTIAL
  no rompa el build por si sola.

## [1.0.0] - baseline

Primera version consolidada: los 8 pilares estrategicos (Evidence
Integrity, Business Logic, Client-Side Intelligence, Attack Path
Intelligence, Security Regression, reduccion de falsos positivos, API
Intelligence, Extension SDK) sobre la base de escaneo pasivo/activo,
proxy, crawler, reportes e interfaz PySide6. Ver `docs/ROADMAP.md` para el
detalle completo de cada fase previa a este changelog.

[1.1.0]: #110---2026-12-09
[1.0.3]: #103---2026-12-09
[1.0.2]: #102---2026-12-09
[1.0.1]: #101---2026-11-28
[1.0.0]: #100---baseline
