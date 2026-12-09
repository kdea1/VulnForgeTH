# Plan de desarrollo por fases - VulnForgeTH

| Fase | Contenido | Estado |
|------|-----------|--------|
| 1 | Arquitectura, UI base, Proyectos, Alcance, Cliente HTTP, Historial, Repeater | **Hecho** |
| 2 | Proxy HTTP/HTTPS con interceptacion + CA local | **Hecho** |
| 3 | Comparador de respuestas en Repeater, pestanas multiples | **Hecho** |
| 4 | Crawler + mapa de superficie de ataque | **Hecho** |
| 5 | Motor de analisis pasivo (headers, cookies, CORS, info disclosure) | **Hecho** |
| 6 | Motor de reglas activas (SQLi, XSS, IDOR, SSRF, etc. - no destructivo) | **Hecho** |
| 7 | Intruder (motor de pruebas de parametros) | **Hecho** |
| 8 | API Security: REST, OpenAPI/Swagger, GraphQL | **Hecho** |
| 9 | Autenticacion, perfiles de usuario/rol, comparacion de permisos | **Hecho (este commit)** |
| 10 | Centro de evidencias, deduplicacion, reduccion de falsos positivos | **Hecho** |
| 11 | Informes (PDF/HTML/JSON/CSV), comparador de escaneos | **Hecho** |
| 12 | Sistema de extensiones/reglas con sandboxing | **Hecho** |
| 13 | TLS Analyzer, JS Analyzer, DNS & Assets | **Hecho** |
| 14 | Hardening, empaquetado (PyInstaller), pruebas de seguridad del propio motor | **Hecho** |

## Como verificar la Fase 1

```bash
cd ThalvexorVuln
python -m venv .venv
./.venv/Scripts/python.exe -m pip install -r requirements.txt
./.venv/Scripts/python.exe -m pytest tests/ -v
./.venv/Scripts/python.exe -m vulnforge.main   # requiere PYTHONPATH=src o instalacion editable
```

Criterio de exito de la Fase 1 (cumplido):
- Crear un proyecto y definir reglas de alcance (ALLOW/DENY).
- Enviar una solicitud HTTP manual desde el Repeater contra un objetivo
  dentro del alcance autorizado.
- Confirmar que una solicitud fuera de alcance se bloquea sin tocar la red.
- Ver la solicitud guardada en HTTP History y reflejada en el Dashboard.
- Suite de pruebas automatizadas en verde para ScopeManager, ProjectManager
  e HttpClient.

## Como verificar la Fase 2 (Proxy)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_certificate_authority.py tests/test_http_io.py tests/test_interception.py tests/test_proxy_server.py -v
```

Criterio de exito de la Fase 2 (cumplido):
- La CA local se genera una sola vez en `~/.vulnforge/ca/` y nunca se
  instala sola; `export_ca_certificate()` solo copia el certificado
  publico a donde el usuario elija, con instrucciones de instalacion
  manual y de retiro.
- El proxy reenvia trafico HTTP y HTTPS (CONNECT + MITM con certificado
  hoja firmado por la CA local) dentro del alcance del proyecto.
- Una solicitud fuera de alcance se bloquea con 403 **sin contactar al
  objetivo real** (verificado en `tests/test_proxy_server.py` contando
  los hits al servidor de prueba).
- Las reglas de interceptacion (`IGNORE` prioritario sobre `INTERCEPT`,
  sobre el interruptor maestro) permiten pausar selectivamente o excluir
  ruido (estaticos, dominios de terceros).
- Una solicitud pausada se puede editar (metodo/URL/headers/body) y
  reenviar o descartar desde la UI, igual que en Burp/ZAP/Caido.
- Verificado manualmente de punta a punta: handshake TLS con el
  certificado forjado por la CA local, reenvio real por TLS al servidor
  de laboratorio, y respuesta relayada y registrada correctamente.

Limitaciones conocidas de la Fase 2 (documentadas, no simuladas):
- Solo se pausan/editan **solicitudes**; la interceptacion de
  **respuestas** (editar antes de devolver al cliente) queda para una
  fase posterior.
- Cada conexion usa un hilo del sistema (no un pool asincrono de alto
  rendimiento); adecuado para uso manual de auditoria, no para trafico
  masivo.
- El cuerpo de la solicitud del cliente soporta `Content-Length` y
  `Transfer-Encoding: chunked`; no se soportan `Expect: 100-continue` ni
  trailers HTTP avanzados.
- `verify_upstream_tls` esta en `True` por defecto; para laboratorios con
  certificados autofirmados en el objetivo real, debe desactivarse
  explicitamente al construir `ProxyServer`.

## Como verificar la Fase 3 (Repeater avanzado)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_repeater_history.py tests/test_response_diff.py -v
```

Criterio de exito de la Fase 3 (cumplido):
- El Repeater soporta varias pestanas independientes (`+ Nueva pestana`),
  cada una con su propio editor, respuesta e historial de envios.
- "Duplicar pestana actual" copia metodo/URL/headers/body a una pestana
  nueva para probar variaciones sin perder el original.
- No se puede cerrar la ultima pestana (siempre queda al menos una).
- Cada envio se guarda en un historial por pestana; hacer clic en una
  fila del historial vuelve a mostrar esa respuesta sin reenviar nada.
- "Comparar respuestas" abre un dialogo que cruza dos envios
  **de cualquier pestana** y muestra codigo de estado, tamano, tiempo,
  encabezados agregados/quitados/cambiados y un diff unificado del
  cuerpo — sin afirmar que una diferencia implique una vulnerabilidad.

Limitaciones conocidas de la Fase 3:
- El historial de comparacion vive solo en memoria durante la sesion
  (no se persiste al cerrar el proyecto); las transacciones si quedan
  en HTTP History porque usan `source="repeater"` en la base de datos.
- No hay todavia una "coleccion" de solicitudes guardadas manualmente
  (guardar solicitudes interesantes para reusar entre sesiones) —
  queda para una fase posterior.

## Como verificar la Fase 4 (Crawler)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_crawler_html_parser.py tests/test_js_scanner.py tests/test_crawler_engine.py -v
```

Criterio de exito de la Fase 4 (cumplido):
- El crawler descubre paginas, enlaces, formularios (con sus campos) y
  endpoints referenciados en archivos JS (heuristica por expresiones
  regulares, documentada como tal).
- Lee `robots.txt` de forma controlada y sigue las URLs declaradas en
  `Sitemap:`, sin interpretar `Disallow` como una autorizacion para
  saltarse el alcance.
- Respeta `max_depth`, `max_pages` y `max_seconds`; puede cancelarse de
  inmediato (`stop()`).
- Corta bucles y duplicados por URL normalizada, y ademas detecta
  paginas con **contenido identico** a una ya vista (hash SHA-256) y las
  marca `is_duplicate`.
- Ninguna URL fuera del alcance del proyecto se contacta nunca: el
  `ScopeManager` se consulta antes de encolar y otra vez antes de la
  solicitud real (defensa en profundidad), igual que en el proxy.
- La superficie descubierta se persiste por proyecto y se representa en
  el panel Crawler como un arbol (relacion padre/hijo real de
  descubrimiento), con un panel de detalle por nodo (parametros,
  formularios, titulo, estado).

Limitaciones conocidas de la Fase 4 (documentadas, no simuladas):
- Solo sigue enlaces `GET` (paginas, scripts, sitemap); no envia
  formularios para descubrir lo que hay "detras" de un POST.
- La extraccion de endpoints en JS es una heuristica de expresiones
  regulares: puede dar falsos positivos/negativos frente a JavaScript
  minificado o generado dinamicamente.
- La superficie se representa como arbol (una URL = un padre), no como
  grafo general con multiples padres por nodo.

## Como verificar la Fase 5 (Escaner pasivo)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_passive_scanner_rules.py tests/test_passive_scanner_engine.py tests/test_passive_scan_persistence.py -v
```

Criterio de exito de la Fase 5 (cumplido):
- Analiza transacciones **ya registradas** en HTTP History (Repeater o
  Proxy): no envia ninguna solicitud nueva.
- 5 reglas independientes y documentadas: encabezados de seguridad
  ausentes (gateadas por Content-Type cuando corresponde: CSP/X-Frame-
  Options/Referrer-Policy solo en HTML), configuracion de cookies
  (Secure/HttpOnly/SameSite), CORS potencialmente inseguro, divulgacion
  de informacion (banners con version, trazas de error en el cuerpo) y
  contenido mixto HTTP dentro de una pagina HTTPS.
- Cada hallazgo separa **severidad** (que tan grave) de **confianza**
  (que tan solida es la evidencia): la ausencia de un encabezado es un
  hecho verificable (`confirmed`), mientras que un CORS que refleja el
  Origin de una sola solicitud queda como `potential` porque una sola
  muestra no prueba que el servidor refleje *cualquier* origen.
- El escaneo es idempotente: volver a escanear una transaccion
  reemplaza sus hallazgos anteriores en vez de duplicarlos.
- Verificado con un smoke test funcional end-to-end: una transaccion
  deliberadamente insegura produce 11 hallazgos correctos (cookies,
  CORS, headers, contenido mixto, banner de servidor) y cero falsos
  positivos sobre una respuesta JSON limpia.

Limitaciones conocidas de la Fase 5 (documentadas, no simuladas):
- Solo analiza transacciones de `HttpTransaction` (Repeater/Proxy); el
  Crawler persiste sus paginas en una tabla separada (`CrawledPage`,
  sin encabezados completos) y todavia no se le puede correr el
  escaner pasivo encima — queda para una fase de integracion posterior.
- `Set-Cookie` se lee como un unico valor de encabezado: si una
  respuesta trae varias cookies en encabezados `Set-Cookie` distintos,
  el almacenamiento actual de encabezados como `dict` puede perder
  todas menos una. Corregirlo requiere que `http_client`/`proxy` guarden
  los encabezados repetidos como lista, lo cual se documenta como
  mejora pendiente, no como bug silencioso.
- La deteccion de trazas de error es una lista fija de marcadores de
  texto (heuristica), no un analizador de logs.

## Como verificar la Fase 6 (Escaner activo)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_injection_points.py tests/test_active_scanner_engine.py tests/test_active_scan_persistence.py -v
```

Criterio de exito de la Fase 6 (cumplido):
- 4 reglas activas, cada una con su contraparte "segura" probada contra
  un servidor de laboratorio para verificar que no generan falsos
  positivos: SQL Injection (error-based + booleana ciega, con payloads
  de solo lectura, nunca UNION/DROP/INSERT/UPDATE), XSS reflejado
  (marcador unico que debe aparecer sin escapar en una respuesta HTML
  para contar como evidencia), manipulacion de ID (heuristica de una
  sola identidad, **explicitamente documentada como NO una confirmacion
  de IDOR/BOLA real** - eso requiere una segunda identidad, que llega en
  la Fase 9) y SSRF confirmado contra un listener local propio (un
  "collaborator" casero, sin depender de ningun servicio externo).
- Controles de seguridad impuestos por el propio motor, no por cada
  regla: por defecto solo se escanean activamente metodos idempotentes
  (GET/HEAD) — escanear POST/PUT/DELETE requiere activar
  `include_mutating_methods` explicitamente (con una confirmacion
  adicional en la UI); cada solicitud de prueba pasa por
  `ActiveScanContext.send()`, que aplica el alcance del proyecto antes
  de enviar nada; un presupuesto maximo de solicitudes por transaccion
  evita un escaneo sin limite.
- El chequeo SSRF solo se ejecuta cuando el alcance del proyecto
  permite destinos privados/loopback (modo laboratorio): confirmarlo
  requiere que el backend contacte un listener en 127.0.0.1 que el
  propio escaner levanta, y el `ScopeManager` bloquearia ese listener
  fuera de modo laboratorio (igual que bloquea siempre el acceso a
  metadata en la nube).
- Los hallazgos activos y pasivos coexisten en la misma tabla
  (`Finding.engine`): re-escanear activamente una transaccion no borra
  sus hallazgos pasivos, y viceversa.
- Verificado con un smoke test funcional end-to-end: una transaccion
  con una SQLi real detectada por el panel Vulnerabilidades, corriendo
  en un `QThread` sin congelar la UI.

Limitaciones conocidas de la Fase 6 (documentadas, no simuladas):
- No hay IDOR/BOLA real (requiere perfiles de dos identidades distintas
  - Fase 9); el chequeo actual es una heuristica de una sola identidad,
  rotulada como tal en su propia descripcion.
- El SSRF solo se confirma cuando apunta a un listener que el propio
  escaner controla (loopback, modo laboratorio); no hay collaborator
  externo/DNS fuera de banda para confirmar SSRF contra un backend que
  no pueda alcanzar 127.0.0.1 del equipo que corre el escaneo.
- XSS solo cubre reflejado (parametro -> respuesta inmediata); no hay
  deteccion de XSS almacenado (requeriria rastrear el payload entre dos
  solicitudes distintas) ni DOM-based (requeriria un navegador real).
- No hay los demas modulos listados en la especificacion original
  (SSRF via cabeceras, deserializacion insegura, etc.); se priorizaron
  los que tenian mejor relacion evidencia/riesgo de falso positivo.

**Actualizacion posterior (a pedido explicito del usuario, para que
ninguna clase de vulnerabilidad quedara solo "documentada como
pendiente" sin intentarse de verdad): se agregaron Path Traversal,
Command Injection, SSTI y XXE como reglas activas reales.**

- **Path Traversal**: secuencias `../` apuntando a `/etc/passwd` (Linux,
  tambien codificado `%2f`) y `win.ini` (Windows); confirma por la
  presencia de un indicador de archivo de sistema (`root:x:0:0:`,
  `[extensions]`) que no estaba en la respuesta base.
- **Command Injection**: deteccion ciega basada en tiempo
  (`; sleep 5`, `| sleep 5`, `$(sleep 5)` — nunca un comando
  destructivo). Cada intento se compara contra una solicitud de control
  enviada en el momento (el mismo valor original, sin payload) para no
  depender de una linea base de tiempo vieja/ruidosa.
- **SSTI**: una expresion matematica (`7*113` = 791, improbable por
  casualidad) en 4 sintaxis de motores de plantillas comunes
  (`${...}`, `{{...}}`, `#{...}`, `<%= ... %>`); confirma si el
  resultado evaluado aparece en la respuesta y no aparecia en la base.
- **XXE**: reutiliza el mismo "collaborator" local casero del SSRF
  (Fase 6) pero reemplazando el CUERPO completo por un documento XML
  con una entidad externa, en vez de sustituir un parametro — por eso
  solo aplica cuando la solicitud base ya es XML, y solo se prueba en
  modo laboratorio.

**Bug real encontrado y corregido al agregar XXE**: `scan_exchange`
tenia un corte temprano `if not points: return []` pensado para las
reglas basadas en parametros (SQLi, XSS...). XXE no usa `points` (opera
sobre el cuerpo completo), asi que una solicitud XML sin parametros de
query/form/json detectables (el caso tipico de XXE) nunca llegaba a
probarse: el motor devolvia `[]` antes de intentar nada. Se encontro
porque el test de integracion fallaba con un `assert False` silencioso,
no porque algo lanzara una excepcion — otro recordatorio de que
"paso el linting" no es lo mismo que "funciona de verdad" (lo mismo
que se le prometio al usuario sobre nada quedando solo simulado).

Todas las reglas nuevas respetan los mismos guardias del motor que las
anteriores: solo GET/HEAD por defecto, presupuesto de solicitudes,
`ScopeManager.check()` antes de cada envio, y nunca un payload
destructivo (sleep/timeout, no `rm`; lectura de archivo, no escritura;
evaluacion matematica, no ejecucion de codigo arbitrario). 12 pruebas
nuevas contra un servidor de laboratorio real, cada una con su
contraparte "segura" para descartar falsos positivos, mas los casos de
seguridad del motor (metodo no idempotente sin opt-in, XXE fuera de
alcance, XXE sobre un cuerpo no-XML). 264/264 tests en verde.

## Como verificar la Fase 7 (Intruder)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_intruder_attack_generator.py tests/test_intruder_engine.py -v
```

Criterio de exito de la Fase 7 (cumplido):
- Deteccion de posiciones reutilizando `extract_injection_points` (query/
  form/JSON), con una tabla donde el analista marca cuales atacar.
- Un editor de payloads por posicion (uno por linea), con diccionarios
  integrados para cargar de inmediato (numeros y booleanos, valores
  limite, caracteres especiales SQL, marcadores XSS, path traversal,
  confusion de tipos) o el analista escribe los suyos.
- 3 modos de ataque verificados contra un servidor de laboratorio:
  sniper (una posicion a la vez, conteo exacto = suma de payloads),
  pitchfork (avance en paralelo, se usa la lista mas corta) y
  cluster_bomb (producto cartesiano completo).
- Controles de seguridad del motor: `max_total_requests` es un limite
  **duro** (se verifico que pedir 4 payloads con el limite en 2 solo
  envia 2), `ScopeManager.check()` se evalua antes de cada solicitud
  (un objetivo fuera de alcance nunca se contacta, aunque se "pida"
  atacarlo), control de concurrencia, limite de velocidad opcional
  (`requests_per_second`) y cancelacion inmediata (`stop()`).
- Resultados en vivo en la tabla (ordenable por cualquier columna, util
  para detectar anomalias de estado/longitud/tiempo como hace un
  analista real), con vista previa de la respuesta por fila.
- Verificado con un smoke test funcional end-to-end: detectar
  posiciones, marcar una, asignarle 3 payloads, correr sniper y ver los
  3 resultados correctos en la UI.

Limitaciones conocidas de la Fase 7 (documentadas, no simuladas):
- No hay un editor de posiciones estilo Burp con marcadores `§...§` en
  texto crudo: las posiciones se detectan automaticamente (query/form/
  JSON) via el mismo extractor del escaner activo, no se pueden marcar
  posiciones arbitrarias dentro de un encabezado o de una parte
  cualquiera del cuerpo.
- La deteccion de "coincidencias" es visual (ordenar columnas en la
  tabla), no un motor de reglas de resaltado automatico por patron.
- Cada solicitud crea su propia conexion dentro de un `httpx.Client`
  compartido entre hilos; no hay reutilizacion fina de conexiones por
  host mas alla de lo que el propio `httpx.Client` ya hace.

## Como verificar la Fase 8 (API Security)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_openapi_importer.py tests/test_api_coverage.py tests/test_rest_analyzer.py tests/test_graphql_analyzer.py tests/test_api_spec_persistence.py -v
```

Criterio de exito de la Fase 8 (cumplido):
- Importa especificaciones OpenAPI 3.x y Swagger 2.0, en JSON o YAML
  (autodetectado), validando la estructura minima antes de persistir
  (nunca se guarda una especificacion que no se pueda parsear).
- Inventario de endpoints con metodo, ruta, resumen, parametros (con su
  ubicacion: path/query/header/cookie) y esquemas de seguridad
  requeridos (heredados de la seguridad global si la operacion no
  declara una propia).
- Comparador de cobertura: cruza el spec contra todo el historial HTTP
  (normalizando `/users/{id}` para que coincida con `/users/42`) y
  separa tres categorias, igual que pide la especificacion original:
  documentados y probados, documentados sin probar, y **usados pero no
  documentados** (rutas "sombra" - un hallazgo de seguridad en si
  mismo: un endpoint de depuracion o una API interna que nadie
  documento pero que alguien esta usando).
- REST: detecta claves de nombre sensible (`password`, `token`,
  `api_key`, etc.) expuestas en cualquier nivel de un cuerpo JSON,
  dejando explicito que el nombre de la clave no prueba que el valor
  sea un secreto real vigente.
- GraphQL: deteccion del endpoint (una consulta minima de solo lectura)
  y prueba de introspeccion estandar (`__schema`), tambien de solo
  lectura. El hallazgo que genera es **siempre informativo**: tener
  introspeccion habilitada no se reporta como una vulnerabilidad
  confirmada, siguiendo explicitamente la advertencia de la
  especificacion original sobre este punto.
- Verificado con un smoke test funcional end-to-end: importar una
  especificacion real, comparar cobertura (1 probado, 1 documentado sin
  probar, 1 sombra no documentada), escanear y encontrar una clave
  sensible real, y probar un endpoint GraphQL con introspeccion
  habilitada - los dos ultimos hallazgos quedan persistidos y visibles
  en el panel Vulnerabilidades.

Limitaciones conocidas de la Fase 8 (documentadas, no simuladas):
- No hay comparacion de permisos entre roles/usuarios (seccion 10 del
  documento original): eso depende de los perfiles de autenticacion de
  una fase posterior.
- GraphQL no prueba limites de profundidad/complejidad de consultas ni
  genera consultas anidadas a partir del esquema descubierto; solo
  detecta el endpoint y corre la introspeccion estandar.
- La generacion automatica de casos de prueba a partir de un esquema
  OpenAPI (mencionada en la especificacion original) no esta
  implementada: el inventario y la comparacion de cobertura si, pero
  no se generan solicitudes de prueba por endpoint automaticamente.

## Como verificar la Fase 9 (Autenticacion)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_auth_profile_builder.py tests/test_session_check.py tests/test_permission_comparison.py tests/test_auth_profile_persistence.py -v
```

Criterio de exito de la Fase 9 (cumplido):
- Perfiles de autenticacion (`AuthProfile`) con tipo cookie/bearer/
  basic/custom_header, persistidos por proyecto. La tabla de la UI
  **siempre** muestra los encabezados redactados (`redact_headers`);
  el valor crudo solo existe en el campo del formulario mientras se
  escribe, nunca se vuelve a mostrar.
- Verificacion de sesion: una sola solicitud de solo lectura, que
  clasifica 401/403 como "probablemente expirada" pero nunca afirma
  que un 200 confirme que la sesion es realmente valida (podria ser
  una pagina de login generica).
- **Comparador de permisos real entre dos identidades**: la misma
  solicitud exacta (metodo, URL, parametros, cuerpo) se envia con las
  credenciales de cada perfil, y se compara. Esto es lo que permite
  pasar de la heuristica de una sola identidad de la Fase 6
  (`id-manipulation-same-identity`, siempre "potencial") a una
  confirmacion real: cuando un perfil obtiene 2xx y el otro 401/403
  para la misma peticion exacta, se genera un hallazgo de severidad
  alta y confianza `high_confidence` (nunca "confirmado" sin reservas,
  porque una sola muestra no sustituye la revision manual del
  contexto).
- Mismo patron de seguridad que en fases anteriores: por defecto solo
  se comparan metodos idempotentes (GET/HEAD), `include_mutating_
  methods=True` explicito habilita POST/PUT/DELETE, y todo pasa por
  `ScopeManager.check()` antes de enviarse.
- Verificado con un smoke test funcional end-to-end: crear dos
  perfiles, confirmar que la tabla los muestra redactados, comparar
  contra un recurso con control de acceso real (admin vs usuario
  normal) y ver el hallazgo de alta confianza persistido en
  Vulnerabilidades.

Limitaciones conocidas de la Fase 9 (documentadas, no simuladas):
- No hay flujos OAuth2/OIDC asistidos (login automatico, refresh de
  tokens); el analista obtiene el token/cookie por su cuenta (ej. desde
  el Proxy o el navegador) y lo pega en el perfil.
- No hay cifrado en reposo de la base de datos del proyecto en si: los
  encabezados de los perfiles se guardan igual que el resto del
  historial HTTP (en SQLite, protegido por los permisos del sistema de
  archivos, igual que la clave privada de la CA de la Fase 2). La
  redaccion cubre la UI y los hallazgos, no un cifrado adicional de la
  base de datos — queda documentado como una mejora de seguridad
  pendiente, no como algo ya resuelto.
- El comparador no mantiene una sesion "viva" entre solicitudes
  (cookies de sesion renovadas automaticamente, CSRF tokens dinamicos,
  etc.): cada perfil envia exactamente los encabezados configurados,
  sin logica de flujo de autenticacion.

## Como verificar la Fase 10 (Centro de evidencias)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_evidence_dedup.py tests/test_passive_scan_persistence.py -v
```

Criterio de exito de la Fase 10 (cumplido):
- Cada hallazgo tiene un estado editable (`FindingStatus`: nuevo,
  confirmado por el analista, falso positivo, ignorado) y una nota
  libre, editables desde el panel Vulnerabilidades sin tocar la base
  de datos a mano.
- "Agrupar duplicados" colapsa los hallazgos por regla (`rule_id`),
  mostrando cuantas rutas distintas afecta cada uno — asi una regla
  que dispara en 40 paginas de la misma aplicacion se ve como una
  fila, no como 40. La normalizacion de URL ignora la query string
  (mismo problema, distinto id en la URL, cuenta como la misma ruta).
- Verificado con un smoke test funcional: 16 hallazgos sobre 2
  transacciones se agrupan en 8 reglas; cambiar el estado de un
  hallazgo a "confirmado por el analista" con una nota se persiste
  correctamente y no afecta a los demas.

Limitaciones conocidas de la Fase 10:
- La vista agrupada es de solo lectura (no se puede cambiar el estado
  de todos los hallazgos de un grupo a la vez); hay que desagrupar
  para editar uno por uno.
- No hay una segunda comprobacion automatica antes de subir un
  hallazgo a "confirmado" (la especificacion menciona esto como una
  mejora posible para el motor de reglas, no implementada todavia).

## Como verificar la Fase 11 (Informes)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_report_redaction.py tests/test_reports_generator.py tests/test_reports_exporters.py tests/test_reports_pdf.py tests/test_scan_diff.py -v
```

Criterio de exito de la Fase 11 (cumplido):
- 4 formatos de exportacion reales: HTML, PDF (reportlab), JSON y CSV.
  El JSON es el formato "completo" (sin perdidas) que usa el
  comparador de escaneos para releer un informe anterior.
- **Redaccion de secretos en la evidencia antes de exportar**: una
  segunda pasada (`core.reports.redaction`) enmascara valores de
  cookies, tokens Bearer/Basic y pares clave=valor con nombres
  sensibles dentro del texto libre de `Finding.evidence`, ademas de la
  redaccion que ya existia en la UI (Fase 1/9). Verificado con un
  smoke test que confirma que una cookie de sesion real (`session=
  supersecreto123`) **no aparece en ningun formato de texto exportado**
  (JSON, HTML ni CSV).
- El informe incluye portada, alcance autorizado, metodologia (OWASP
  WSTG como referencia, sin afirmar cumplimiento total), resumen
  ejecutivo por severidad, cada hallazgo con evidencia/descripcion/
  recomendacion, y una seccion de limitaciones explicita (que no se
  probo, que es heuristico, que requiere verificacion manual).
- Comparador de escaneos (`scan_diff.compare_scans`): correlaciona
  hallazgos entre dos informes por un identificador estable
  (`rule_id` + metodo + URL sin query string, no el id de base de
  datos ni el titulo) y clasifica en nuevos/corregidos/persistentes/
  cambios de severidad. Verificado con un smoke test: agregar un
  hallazgo nuevo entre dos generaciones del informe lo detecta
  correctamente sin marcar como "nuevos" los 8 hallazgos que ya
  estaban antes.

Limitaciones conocidas de la Fase 11:
- El HTML exportado no incluye CSS externo (todo inline) para que sea
  un archivo unico y portable; no es pixel-perfect para impresion.
- El PDF usa un layout simple (reportlab Platypus basico), sin
  portada grafica ni tabla de contenidos clicable.
- El comparador de escaneos requiere que el usuario guarde y conserve
  manualmente el JSON de cada escaneo anterior; no hay un historial de
  informes generados dentro del propio proyecto todavia.

## Como verificar la Fase 12 (Extensiones)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_custom_rule_spec.py tests/test_custom_rule_engine.py tests/test_custom_rule_persistence.py -v
```

Criterio de exito de la Fase 12 (cumplido):
- Una regla personalizada es **un dato**, no codigo: 4 tipos de
  coincidencia (`header_missing`, `header_present`, `header_regex`,
  `body_regex`), cada uno descrito por campos fijos (nombre del
  encabezado, patron de regex, severidad, confianza). No existe ningun
  campo que acepte una instruccion ejecutable — esa es la forma en que
  esta fase cumple "sandboxing": por ausencia total de ejecucion de
  codigo arbitrario, no por aislar un interprete.
- Validacion estricta antes de persistir cualquier regla
  (`validate_custom_rule_data`): nombre obligatorio, tipo de
  coincidencia dentro del conjunto permitido, regex compilable,
  severidad/confianza dentro de los valores validos del sistema. Una
  regla invalida nunca llega a la base de datos.
- Activacion/desactivacion individual (`enabled`), e
  importar/exportar reglas como JSON para compartirlas entre
  proyectos.
- Las reglas personalizadas corren en su propio motor (`engine=
  "custom"` en `Finding`), separado del escaner pasivo integrado:
  escanear con reglas personalizadas no borra ni duplica los
  hallazgos del motor pasivo, y viceversa (mismo patron que
  pasivo/activo/api de fases anteriores).
- Verificado con un smoke test funcional: una regla `body_regex` que
  busca una version expuesta en el cuerpo HTML dispara correctamente
  sobre el historial, y el conjunto de reglas se exporta e importa
  entre dos proyectos distintos sin perder informacion.

Limitaciones conocidas de la Fase 12:
- Solo cubre analisis **pasivo** (sobre datos ya descargados); no hay
  reglas personalizadas activas (que envien solicitudes de prueba
  propias) — eso requeriria un lenguaje de payloads mas amplio con
  mayores implicaciones de seguridad, fuera del alcance de esta fase.
- No hay control de versiones de reglas ni un marketplace/catalogo
  compartido; el mecanismo de compartir es el archivo JSON exportado.

## Como verificar la Fase 13 (TLS/JS/DNS)

```bash
./.venv/Scripts/python.exe -m pytest tests/test_tls_analyzer.py tests/test_js_secrets.py tests/test_dns_resolver.py -v
```

Criterio de exito de la Fase 13 (cumplido):
- **TLS Analyzer**: handshake TLS real (dos conexiones: una con
  validacion estandar para saber si el certificado seria aceptado por
  un navegador, otra sin validar para poder inspeccionarlo igual y
  explicar por que no es de confianza). Detecta certificado vencido,
  por vencer (<30 dias), no confiable, autofirmado, y protocolo
  obsoleto (SSLv2/SSLv3/TLSv1.0/TLSv1.1). Gateado por
  `ScopeManager.check_host()` (nueva, reutiliza la misma logica de
  `check()` para modulos que no trabajan con URLs HTTP).
- **JS Analyzer**: busqueda heuristica de secretos (AWS Access Key,
  clave de API de Google, token de Slack, JWT, asignacion generica de
  api_key, bloque de clave privada) y de referencias a source maps
  expuestos, sobre archivos .js ya en el historial HTTP. Ningun
  hallazgo se marca `CONFIRMED` — siempre `POTENTIAL`, siguiendo la
  advertencia explicita de la especificacion de que una cadena con
  forma de clave no prueba que sea una credencial real.
- **DNS & Assets**: resuelve A/AAAA/MX/NS/TXT/CNAME para un dominio ya
  autorizado en el alcance, sin enumeracion automatica de subdominios
  (deliberado, para no convertirse en "un motor de exploracion
  indiscriminada" como advierte la especificacion original).
- **Verificado contra un sitio real en produccion** (a pedido del
  usuario, sobre un dominio de su propiedad): el escaner pasivo
  encontro exactamente 1 hallazgo real (`X-Powered-By: Next.js`) sobre
  una pagina con CSP/HSTS/X-Frame-Options/nosniff correctos — sin
  falsos positivos. El TLS Analyzer confirmo un certificado real,
  valido, de confianza, TLSv1.3. **Esta prueba revelo y permitio
  corregir un bug real** en el resolver DNS (ver abajo).

### Bug encontrado y corregido durante la verificacion contra un sitio real

El resolver DNS del sistema en el entorno de pruebas tenia configurados
nameservers privados inalcanzables (de una VPN/sandbox) que no
responden ni rechazan la conexion. Esto exponia dos problemas reales:

1. `dns.resolver.Resolver.lifetime` no es una cota dura confiable
   cuando un nameserver configurado esta en un agujero negro de red
   (sin ICMP-unreachable): la consulta podia colgarse mucho mas alla
   del timeout configurado. Solucion: cada consulta se ejecuta en un
   hilo con un limite de tiempo de pared impuesto desde afuera
   (`ThreadPoolExecutor` + `future.result(timeout=...)`).
2. El primer intento de arreglo introdujo un segundo bug: usar
   `with ThreadPoolExecutor() as executor:` hace que `shutdown(wait=
   True)` se ejecute al salir del bloque, esperando igual al hilo
   colgado y anulando el timeout que se acababa de imponer. Se corrigio
   llamando `shutdown(wait=False, cancel_futures=True)` explicitamente.
3. Una vez corregido el colgado, la funcion funcionaba pero tardaba
   ~30s (reintentaba el resolver roto del sistema en cada uno de los 6
   tipos de registro). Se agrego una heuristica: si el resolver del
   sistema falla en el primer tipo de registro, se deja de intentar
   para el resto de la consulta -> bajo a ~5s.

Ninguno de estos tres problemas aparecia en las pruebas contra
`localhost`/servidores de laboratorio (que no hacen resolucion DNS real
de dominios publicos); solo se manifesto al salir a internet de
verdad, lo que confirma el valor de probar contra un objetivo real y
no solo contra el laboratorio local.

Limitaciones conocidas de la Fase 13:
- No hay deteccion de limites de profundidad/complejidad en GraphQL
  (sigue pendiente, ya documentado desde la Fase 8).
- No hay enumeracion de subdominios ni analisis de certificate
  transparency logs (fuera del alcance deliberado de esta fase).
- La heuristica de secretos en JS no cubre ofuscacion avanzada
  (concatenacion de strings, codificacion base64 de la clave, etc.).

## Fase 14: Hardening, empaquetado, revision final (todas las fases completas)

Criterio de exito de la Fase 14 (cumplido):
- **Revision de seguridad del propio motor**: se audito el codigo
  fuente buscando patrones peligrosos (`eval`, `exec` de Python,
  `os.system`, `subprocess`, `pickle.load`, `yaml.load` sin `safe_`) -
  ninguno presente fuera de `app.exec()`/`dialog.exec()` de Qt (que no
  tienen relacion con el `exec()` peligroso de Python). Se confirmo que
  toda la persistencia pasa por el ORM de SQLAlchemy con parametros
  bindeados (sin SQL crudo en texto en ningun lado de la aplicacion -
  el unico SQL armado por concatenacion de strings esta, a proposito,
  en `lab/vulnerable_lab_server.py`, el blanco de practica
  deliberadamente vulnerable, no en el producto). Se confirmo que el
  nombre de un proyecto nunca puede generar un path traversal al crear
  el archivo `.vfproj` (`_slugify` reduce el nombre a
  `[A-Za-z0-9_-]` antes de usarlo como nombre de archivo). Se confirmo
  que el `CONNECT` del proxy nunca contacta al objetivo real antes de
  que `ScopeManager.check()` apruebe la primera solicitud real dentro
  del tunel (el MITM local no requiere contactar el host remoto).
- **Empaquetado real con PyInstaller**: `AldaKaerVulnForge.spec`
  compila la aplicacion a un ejecutable de escritorio standalone para
  Windows. No alcanzo con que la compilacion terminara sin errores: se
  verifico manualmente que el `.exe` resultante **abre la ventana
  principal de verdad** (titulo confirmado via `Get-Process`), se
  mantiene estable varios segundos sin crashear, e inicializa
  `~/.vulnforge/` como lo haria ejecutando desde el codigo fuente. Ver
  [docs/PACKAGING.md](PACKAGING.md) para el procedimiento completo.
- Version de la aplicacion actualizada de `0.1.0-phase1` a `1.0.0`
  (las 14 fases del roadmap original estan implementadas), reflejada
  en el titulo de la ventana principal.

Limitaciones conocidas de la Fase 14 (documentadas, no simuladas):
- El empaquetado solo se construyo y verifico en Windows; no se probo
  en macOS/Linux.
- El ejecutable no esta firmado digitalmente (Windows SmartScreen
  probablemente advierta la primera vez que se abre, como con
  cualquier binario no firmado) y no hay instalador tradicional (es
  una carpeta portable, no un `.msi`).
- No se agrego una licencia de codigo abierto: el usuario mencionó
  querer competir comercialmente con herramientas como Burp Suite
  Professional, asi que elegir una licencia (o mantenerlo privado) es
  una decision de negocio que le corresponde a el, no algo para asumir
  por defecto.
- "Pruebas de seguridad del propio motor" cubrio una revision estatica
  dirigida (grep de patrones peligrosos + verificacion manual de los
  puntos criticos ya identificados a lo largo del proyecto: scope,
  SQL, paths, proxy) **mas un analisis SAST automatizado real con
  bandit** sobre las 8245 lineas de `src/vulnforge/`: 0 hallazgos de
  severidad media/alta, y los 6 de severidad baja son patrones
  deliberados (try/except/pass documentados en el propio codigo para
  que una regla o callback roto no tumbe el motor, y un
  `random.randint` usado solo como marcador unico anti-colision para
  el payload de XSS, no con ningun fin criptografico). No se corrio
  ademas semgrep contra el propio codigo.
- **`pip-audit` contra las dependencias reales encontro CVEs reales**:
  `cryptography` 42.0.8 (fijado desde la Fase 2) tenia 13 avisos de
  seguridad conocidos (varios CVE/GHSA), con fix recien en 49.0.0 y
  despues en 50.0.0; `pytest` 8.4.2 tambien tenia uno. Se actualizaron
  ambos (`cryptography` a 50.0.2, `pytest` a 9.x, y `pytest-asyncio` a
  1.x porque la version anterior no era compatible con pytest 9) y se
  volvio a correr `pip-audit`: **0 vulnerabilidades conocidas**. Se
  corrieron las 264 pruebas de nuevo tras la actualizacion (siguen en
  verde) y se recompilo y reverifico el ejecutable con las
  dependencias nuevas (sigue abriendo la ventana correctamente). Un
  recordatorio mas de que fijar versiones al principio de un proyecto
  largo sin volver a revisarlas periodicamente es, en si mismo, un
  riesgo de seguridad real, no teorico.

## Post-roadmap: conectar Crawler y Escaneres

El Crawler (Fase 4) y los escaneres (pasivo/activo/API/JS/reglas
personalizadas) estaban desconectados: el Crawler guardaba lo que
descubria en `CrawledPage` (solo resumen: titulo, parametros, estado),
y los escaneres solo leian `HttpTransaction` (lo que paso por Repeater
o Proxy). Para auditar lo que el Crawler encontraba habia que repetir
cada solicitud a mano.

Se conectaron sin crear un tercer camino de datos: `CrawledPageResult`
ahora trae la respuesta completa (headers, cuerpo, tamano, duracion), y
`CrawlerPanel` suma cada pagina descubierta (con respuesta real, sin
duplicados) al mismo HTTP History que ya usan Repeater y Proxy
(`source="crawler"`). Con eso, **todos los escaneres existentes
funcionan sobre lo que trae el Crawler sin que ninguno tuviera que
cambiar una linea** - es la misma tabla que ya sabian leer.

Se agrego un boton "Escanear lo descubierto" en el panel Crawler que
corre de una sola vez los escaneres no destructivos (pasivo, API,
JS, reglas personalizadas) sobre todo el historial. El escaneo
**activo** (SQLi/XSS/etc., que envia solicitudes de prueba reales)
queda deliberadamente afuera de este boton: sigue requiriendo que el
usuario lo dispare desde Vulnerabilidades, donde ya tiene su propia
confirmacion para metodos mutantes - no se agrega una segunda via para
lanzar trafico activo sin ese control.

Verificado con un smoke test funcional end-to-end real: rastrear un
sitio de 2 paginas, confirmar que ambas aparecen en HTTP History
(`source="crawler"`), y que "Escanear lo descubierto" encuentra 10
hallazgos reales (headers de seguridad ausentes) sin haber tocado
Repeater ni Proxy en ningun momento. 1 prueba nueva en
`test_crawler_engine.py` (la respuesta completa llega en
`CrawledPageResult`). 265/265 tests en verde.

## Post-roadmap: interceptacion de RESPUESTAS en el Proxy

El Proxy (Fase 2) solo pausaba/editaba SOLICITUDES antes de reenviarlas
al servidor real; lo que volvia del servidor se entregaba al cliente
sin poder pausarlo ni editarlo, una limitacion documentada desde esa
fase.

`InterceptionController` gana un segundo interruptor maestro
(`master_enabled_response`) independiente del de solicitudes, pero
reutilizando el MISMO conjunto de reglas de host/ruta/metodo (una regla
IGNORE/INTERCEPT vale para decidir si pausar en cualquiera de las dos
etapas). `PendingExchange` gana un campo `stage` ("request"|"response")
y, para la etapa de respuesta, `status_code`/`edited_status_code`.
`http_proxy_server._process_request` llama a
`maybe_intercept_response(...)` justo despues de recibir la respuesta
del servidor real y ANTES de entregarsela al cliente - el servidor real
ya fue contactado en ese punto (no tiene sentido pausar antes, la
respuesta no existe todavia), y lo que se decide pausar es que recibe
el CLIENTE, no si se contacta al servidor.

Panel Proxy: nuevo checkbox "Interceptar tambien las respuestas", la
tabla de pausados ahora muestra una columna "Etapa", y el editor
muestra un campo de codigo de estado HTTP habilitado solo cuando la
fila seleccionada es una respuesta (los campos de metodo/URL se
deshabilitan en ese caso, ya que no tiene sentido editarlos sobre una
respuesta).

7 pruebas nuevas en `test_interception.py` (interruptor independiente,
reglas IGNORE aplicando tambien a respuestas, bloqueo/resolucion con
`edited_status_code`) mas 3 pruebas de integracion reales en
`test_proxy_response_interception.py` contra un servidor de
laboratorio real con un cliente de socket crudo: la respuesta se pausa
con el cuerpo/codigo REAL del servidor, se edita (codigo 200 -> 403,
cuerpo reemplazado), y el cliente recibe la version editada - nunca la
original. Tambien se probo "drop" (el cliente nunca ve la respuesta
real) y que las solicitudes no se pausan cuando solo el interruptor de
respuestas esta activo. 273/273 tests en verde.

## Post-roadmap: analisis de brechas frente a Burp/ZAP/Caido, ronda 2

Tras conectar Crawler+Escaneres y la interceptacion de respuestas, se
pidio explicitamente seguir cerrando brechas frente a escaneres
profesionales. Se elgieron las 4 restantes de la lista ofrecida:
HTTP Request Smuggling, WebSocket, XSS almacenado y Crawler con
Playwright (navegador real).

### HTTP Request Smuggling (CL.TE / TE.CL)

Nueva regla independiente de las de `scanner/active/rules.py`:
`core/scanner/smuggling.py`. No es parametrica (no depende de un punto
de inyeccion de query/form/json) porque la smuggling es una propiedad
de como el front-end y el back-end de una arquitectura con proxy
intermedio interpretan de forma DISTINTA `Content-Length` y
`Transfer-Encoding` en la misma conexion TCP - se prueba una vez por
host:puerto, usando los payloads de temporizacion documentados
publicamente (metodologia de PortSwigger).

Deliberadamente NO envia un payload de contrabando real contra otros
usuarios: abre su propia conexion nueva, envia el sondeo, y solo mide
si esa conexion se queda esperando bytes que nunca llegan (el sintoma
de un desacuerdo real front-end/back-end), cerrandola enseguida.
Confianza `potential` (temporizacion, no concluyente por si sola).
Apagada por defecto en `ActiveScanConfig.enable_http_smuggling` (a
diferencia de las demas reglas activas) porque, a diferencia de
SSRF/XXE que solo tocan un collaborator local, esto abre conexiones
contra el objetivo REAL; el panel Vulnerabilidades pide confirmacion
explicita antes de activarla.

Probado con un servidor TCP minimo de laboratorio que simula el
sintoma (se demora ante encabezados ambiguos) sin necesitar levantar
una arquitectura real de dos niveles: 4 pruebas en `test_smuggling.py`
mas 2 de integracion con el motor en `test_active_scanner_smuggling.py`
(apagado por defecto, reportado solo al activarlo explicitamente).

### WebSocket: relevo transparente + historial en el Proxy

El Proxy (Fase 2/post-roadmap) solo entendia HTTP; una conexion
WebSocket (chat, trading, dashboards en vivo) era invisible. Nuevo
modulo `core/proxy/websocket_proxy.py`: detecta el handshake de
upgrade (`Upgrade: websocket`), abre su propia conexion nueva al
servidor real, reenvia el handshake tal cual, y si la respuesta es
"101 Switching Protocols" relaya cada frame BYTE POR BYTE en ambas
direcciones sin modificarlo (nunca re-enmascara ni reconstruye un
frame que reenvia). Cada frame se decodifica aparte, solo para
guardarlo en un historial nuevo (tabla `websocket_messages`, visible
en un panel nuevo dentro de Proxy).

Limitacion conocida y documentada, no simulada: esta entrega es
captura/historial, no pausar-editar un mensaje WS a mitad de vuelo
como ya existe para HTTP - eso requeriria reconstruir y re-enmascarar
el frame editado, y queda fuera de esta entrega.

Probado con un cliente de socket crudo real + un servidor WS de
laboratorio real (su propio handshake y eco, sin usar el codigo de
produccion) atravesando el `ProxyServer` real: 2 pruebas de
integracion en `test_websocket_proxy.py` confirman que el texto y los
bytes binarios llegan identicos al otro lado y que cada frame queda
registrado con la direccion correcta.

### XSS almacenado (dos solicitudes separadas)

`run_xss_checks` ya cubria el reflejado (el payload aparece en la
MISMA respuesta que lo recibio). Nueva regla `run_stored_xss_checks`
en `scanner/active/rules.py`: envia el marcador en una solicitud y lo
busca en una SEGUNDA solicitud, SEPARADA, a la URL base (sin el
payload en esa segunda solicitud) - el patron real de "lo mando por un
formulario y se ve sin escapar despues en el perfil/comentario/etc.".
Confianza `high_confidence` (mas fuerte que el reflejado: confirma
persistencia real, no solo un eco inmediato). Activada por defecto
junto a las demas reglas activas (`enable_stored_xss`).

Nota de honestidad ya establecida para otras reglas que escriben en
campos reales: el marcador puede quedar guardado de forma persistente
en la aplicacion probada - es inherente a probar almacenamiento, no un
efecto secundario evitable. El marcador es inocuo (una funcion que no
existe, nunca ejecuta nada real).

Probado contra un servidor de laboratorio con un endpoint que acumula
"comentarios" sin escapar y su contraparte que SI escapa
(`html.escape`): 3 pruebas en `test_active_scanner_stored_xss.py`
(detecta en el vulnerable, no en el seguro, se puede desactivar).

### Crawler con Playwright (navegador real)

El crawler HTTP (Fase 4) solo ve el HTML que manda el servidor; una
SPA moderna que agrega enlaces o llama a su API via `fetch()` despues
de cargar es invisible para el. Nuevo motor
`core/crawler/playwright_engine.py`, con la MISMA interfaz publica que
`CrawlEngine` (start/stop/is_running/pages_done) para que el panel
pueda intercambiarlos sin tocar el resto del cableado (historial,
escaneres): lanza un Chromium headless real (Playwright), navega cada
URL de la cola con `wait_until="networkidle"`, y extrae los enlaces
del DOM YA RENDERIZADO (tras ejecutar JS), no del HTML inicial.

Seguridad: el alcance se aplica en DOS lugares, no solo al decidir que
URL visitar a continuacion (igual que el crawler HTTP) - tambien via
`page.route("**/*", ...)`, que INTERCEPTA Y ABORTA cualquier solicitud
que el navegador intente por su cuenta mientras renderiza (imagenes,
XHR, fetch, websockets, recursos de terceros), para que un script de
la propia pagina no pueda hacer que el navegador contacte un host
fuera de alcance que el BFS nunca aprobo.

Es una dependencia pesada y opcional: Playwright no viene con los
binarios del navegador (eso exige correr `playwright install
chromium` una sola vez, aparte de `pip install playwright`). El panel
Crawler comprueba disponibilidad ANTES de arrancar
(`playwright_engine.is_available()`) y avisa con el motivo exacto en
vez de fallar a mitad de rastreo o simular un resultado; checkbox
nuevo "Usar navegador real (Playwright, ejecuta JS - para SPAs)".

Verificado con un Chromium headless REAL (no mockeado) contra un
servidor de laboratorio con una SPA minima: un script agrega un
`<a href="/secret-page">` al DOM despues de cargar y hace `fetch()` a
su propia API y a un host "fuera de alcance". `test_playwright_crawler.py`
prueba primero, como control, que el crawler HTTP normal JAMAS ve ese
enlace (confirma que el gap es real); despues prueba que el crawler
con Playwright SI lo descubre (y lee su titulo real, "Pagina secreta");
y que el `fetch()` hacia el host fuera de alcance (`localhost`, que no
coincide con la unica regla ALLOW del proyecto, `127.0.0.1`) nunca
llego a la red real (contador de hits en 0) - el `route.abort()` lo
corto antes. Las pruebas se saltan automaticamente (no se simulan) si
Playwright/Chromium no estan disponibles en el entorno donde corren.

### Resultado

286/286 tests en verde. `bandit` en 0 hallazgos medium/high (se corrigio
un SHA-1 marcado como posible uso criptografico en el handshake de
WebSocket, agregando `usedforsecurity=False`: lo exige el protocolo
RFC 6455, no protege ningun secreto). `pip-audit` limpio (se aprovecho
para subir `dnspython` a 2.9.2 y cerrar un CVE sin relacion con este
trabajo).

## Post-roadmap: brechas DONDE SUPERAR a Burp/ZAP, no solo igualarlos

Se pidio seguir con items que ni Burp/ZAP/Caido traen de fabrica, no
solo paridad. De los 4 propuestos (correlacion CVE, cadenas de ataque,
diff entre escaneos, exportacion SARIF/CI), se descubrio que el
"diff entre escaneos" YA EXISTIA (`core/reports/scan_diff.py` +
`ReportsPanel._run_comparison`, de una fase anterior de este mismo
proyecto) - no se reconstruyo, solo se confirmo que esta completo y
wireado. Los otros 3 son nuevos.

### Correlacion CVE (NVD publico)

Nuevo paquete `core/cve/` con 3 modulos deliberadamente separados:

- `signatures.py`: extrae pares producto+version (ej. "Apache"+"2.4.49")
  de los encabezados `Server`/`X-Powered-By` ya guardados en el HTTP
  History - la misma senal que ya usaba la regla pasiva
  `server-banner-version`, pero ahora parseada en campos en vez de
  quedar como texto libre. Sin red.
- `nvd_client.py`: consulta la API publica del NVD
  (`services.nvd.nist.gov`) por ese producto+version. Dos aclaraciones
  de diseno explicitas en el modulo: (1) nunca se envia el host/URL del
  objetivo a NVD, solo el nombre+version del producto (ya publico en el
  propio banner); (2) esto NO pasa por `ScopeManager` a proposito - no
  es una solicitud contra el objetivo de la auditoria, es una consulta
  a una base de datos publica de vulnerabilidades, conceptualmente
  igual que buscar en una wordlist offline.
- `correlator.py`: recorre el historial, deduplica consultas por
  (producto, version) unico (cache en memoria + pausa de 2s entre
  consultas distintas para respetar el limite de tasa publico de NVD
  sin clave de API), y genera un `Finding` por CVE encontrado -
  confianza siempre `POTENTIAL` (un banner no prueba que el CVE
  realmente aplique: puede estar parcheado sin cambiar el numero de
  version, o ser falso). `query_fn` es inyectable para poder probar el
  agrupado/dedup sin red real.

Bug real encontrado y corregido probando contra el servicio real (no
en una prueba simulada): NVD esta detras de Cloudflare, que devuelve
503 para el User-Agent generico que manda httpx por defecto
(`python-httpx/x.x`), tratandolo como bot - aun cuando la API en si no
exige nada especial. Se agrego un User-Agent de navegador real a las
solicitudes; confirmado con una consulta real que devuelve
CVE-2021-41773 (el path traversal conocido de Apache 2.4.49).
Limitacion conocida y documentada: el NVD publico sin clave de API es
inherentemente inestable (503s intermitentes, limite de tasa bajo) -
por eso una consulta que falla NUNCA tumba la correlacion completa
(se omite y se reporta aparte), y la prueba de integracion real
(`test_cve_nvd_client.py`) se salta sola, sin simular nada, si el
servicio no responde en ese momento.

Wireado en el panel Recon: boton "Correlacionar banners del historial
con CVEs", corre en un hilo aparte (puede tardar varios segundos por
el limite de tasa), guarda los hallazgos en Vulnerabilidades via
`OpenProject.scan_history_for_cve_correlation()` (reemplaza por
transaccion, igual que los demas motores - no acumula en escaneos
repetidos).

15 pruebas nuevas: `test_cve_signatures.py` (extraccion, sin red),
`test_cve_correlator.py` (agrupado/dedup/manejo de errores con
`query_fn` inyectado, sin red), `test_project_manager_cve.py`
(persistencia e idempotencia, con el correlador inyectado), y
`test_cve_nvd_client.py` (1 prueba de integracion real contra NVD,
auto-saltable).

### Cadenas de ataque

Nuevo paquete `core/chains/`: `engine.py` define el motor generico
(agrupa los hallazgos ya guardados por HOST y comprueba, por cada
patron declarado, si todos sus pasos tienen al menos un hallazgo que
coincide en ese host) y `patterns.py` define 3 cadenas concretas sobre
rule_id/categoria REALES ya producidos por los motores existentes (no
hipoteticos):

1. `xss-to-session-hijack`: XSS reflejado o almacenado + cookie de
   sesion sin HttpOnly en el mismo host -> secuestro de sesion via
   `document.cookie`.
2. `cors-credentials-to-idor-exfil`: CORS que permite un origen con
   credenciales (wildcard+credentials, o reflexion del Origin
   especificamente cuando Access-Control-Allow-Credentials es true) +
   control de acceso roto (IDOR/BOLA, de la prueba de una sola
   identidad o de la comparacion entre perfiles) -> exfiltracion
   cross-origin de datos de otro usuario.
3. `sqli-with-error-disclosure`: SQL Injection confirmada + traza de
   error expuesta en el mismo host -> explotacion mas rapida (menos
   adivinar a ciegas).

Es puro analisis sobre hallazgos YA guardados (nunca envia una
solicitud nueva ni repite un escaneo), y cada patron deja explicito en
su `impact` que es una hipotesis razonable por coincidir en el mismo
host, no una prueba de explotacion end-to-end confirmada - hace falta
verificarla manualmente antes de reportarla como cierta.

Wireado en Vulnerabilidades: boton "Buscar cadenas de ataque" debajo
de la barra de escaneo, con una vista de texto que dibuja cada cadena
como una fecha de pasos (`[1] hallazgo -> [2] hallazgo => IMPACTO`),
ordenadas por severidad.

9 pruebas nuevas: `test_attack_chains.py` (agrupado por host,
deteccion de los 3 patrones, el caso CORS con/sin credenciales
reflejadas, un host disparando mas de un patron a la vez) y
`test_project_manager_chains.py` (contra `FindingRow` real de la base,
no objetos de prueba simples - confirma que el duck-typing funciona
tambien con el Enum de severidad de SQLAlchemy).

### Exportacion SARIF/CI

Nueva funcion `exporters.to_sarif(report) -> str`: convierte el informe
a SARIF 2.1.0 (Static Analysis Results Interchange Format), el formato
que entienden GitHub Code Scanning, Azure DevOps y la mayoria de
pipelines de CI/CD - ninguno de los otros formatos que ya existian
(HTML/PDF/JSON/CSV) se integra ahi directamente. Nueva opcion "SARIF
(CI/CD, GitHub Code Scanning)" en el combo de formato del panel
Informes.

Decisiones de diseno explicitas en el codigo:

- Una entrada en `runs[].tool.driver.rules` por cada `rule_id` UNICO
  (SARIF separa la definicion de la regla de sus resultados
  individuales); varios hallazgos del mismo rule_id comparten una sola
  definicion y solo difieren en sus "results".
- `level` (error/warning/note, lo que determina si un pipeline de CI
  puede hacer fallar un build) mapeado desde nuestra severidad
  (critical/high -> error, medium -> warning, low/informational ->
  note); `security-severity` (0.0-10.0 estilo CVSS) agregado para que
  GitHub Code Scanning pueda ordenar/filtrar por severidad numerica.
- Como VulnForge es un escaner DINAMICO (prueba una app en ejecucion),
  no uno ESTATICO (no analiza codigo fuente), no hay un archivo+linea
  real al que apuntar: se usa la URL del hallazgo como
  `physicalLocation.artifactLocation.uri`, la misma convencion que usa
  el exportador SARIF oficial de OWASP ZAP para resultados DAST (no es
  una invencion de este proyecto).

5 pruebas nuevas en `test_reports_exporters.py`: JSON valido con el
schema correcto, una regla por rule_id unico (no una por hallazgo),
nivel/ubicacion correctos por resultado, que 2 hallazgos del mismo
rule_id comparten una sola definicion de regla, y que un informe vacio
no rompe (rules/results vacios, no un error).

### Resultado (ronda 2)

314/315 tests en verde (1 prueba se salta sola si NVD no responde en
ese momento - comportamiento esperado, no una falla). `bandit` sin
hallazgos nuevos en `core/cve/`, `core/chains/` ni `core/reports/`.

## Post-roadmap: rediseno visual del Dashboard

El usuario senalo que el Dashboard (y el resto de los paneles) se veian
"muy simples": 4 numeros sueltos sin estilo, apilados arriba, con mucho
espacio vacio abajo - ningun grafico en toda la aplicacion.

Se agrego `QFrame#Card` al stylesheet (`ui/theme.py`): borde, fondo
propio, radio, y una barra de acento lateral - antes `StatCard` eran
dos `QLabel` sin marco. Se descubrio que `PySide6` ya trae `QtCharts`
(ningun `requirements.txt` nuevo hizo falta): se agrego un grafico de
barras horizontales real con la cantidad de hallazgos por severidad
(`_SeverityChartCard`), y una tarjeta de "Actividad reciente" con las
ultimas transacciones del HTTP History, coloreadas por estado
(`_RecentActivityCard`). Si no hay hallazgos/trafico todavia, se dice
explicitamente en vez de mostrar un grafico vacio raro - no se simula
data de relleno.

`SEVERITY_COLORS` (critical/high/medium/low/informational -> hex) se
centralizo en `ui/theme.py`: antes vivia duplicado dentro de
`vulnerabilities_panel.py`; ahora ese panel lo importa de ahi, asi el
color de una severidad es el mismo en toda la app (Dashboard y tabla de
hallazgos) sin mantener dos copias.

El Dashboard no se actualizaba cuando se guardaban hallazgos desde OTRO
panel (CVE, cadenas de ataque, escaneos) - solo lo hacia al guardar una
transaccion HTTP. En vez de cablear un callback desde cada boton de
cada panel, `MainWindow._on_nav_changed` ahora llama a
`dashboard_panel.refresh()` cada vez que se VUELVE al Dashboard - mas
simple y a prueba de futuros paneles que tambien guarden hallazgos.

Verificado sin mock: construccion y poblado del `DashboardPanel` (con
datos de severidad y de actividad reciente reales) y navegacion
completa de `MainWindow` corridos con Qt en modo offscreen
(`QT_QPA_PLATFORM=offscreen`), sin excepciones. 315/315 tests en verde
(no se agrego ninguna prueba automatizada de UI nueva: el proyecto no
tiene pruebas de UI en ningun panel, ver `tests/`; la verificacion aqui
fue funcional/manual, no con pytest).

## Post-roadmap: rediseno visual de Vulnerabilidades y Recon

Misma pasada visual que el Dashboard, pedida explicitamente para estos
dos paneles tambien.

**Vulnerabilidades**: nueva `SeverityBadgeRow`
(`ui/widgets/severity_badges.py`, reutilizable) - una fila de pastillas
de color (CRITICA/ALTA/MEDIA/BAJA/INFORMATIVA con su cuenta) arriba de
la tabla, que se actualiza en cada `refresh()`. La celda de severidad
de cada fila paso de ser solo texto coloreado a una insignia real
(fondo tenue del mismo color + texto en negrita, usando el formato
ARGB de 8 digitos que entiende `QColor`/QSS). Tabla con filas alternadas
(`setAlternatingRowColors`, nuevo `alternate-background-color` en
`theme.py`).

**Recon**: cada analizador (TLS, JS, DNS, CVE) quedo envuelto en su
propia `QFrame#Card` (la misma tarjeta que ya uso el Dashboard), en vez
de flotar todo junto sobre el fondo de la pagina. Los resultados de TLS
y DNS, que antes eran un bloque de texto en un `QPlainTextEdit`, ahora
son una tabla Campo/Valor real (`_kv_table`/`_set_kv_rows`, helpers
compartidos dentro del panel): el certificado TLS muestra "De confianza"
en verde/rojo y "Dias restantes" en amarillo/rojo segun que tan cerca
este de vencer; los registros DNS muestran cada tipo en su propia fila,
y un error de resolucion aparece en rojo en vez de mezclado con el
resto del texto.

`SEVERITY_COLORS` (ya centralizado en `theme.py` desde el rediseno del
Dashboard) es la unica fuente de esos colores en los tres lugares
(Dashboard, tabla de Vulnerabilidades, insignias nuevas).

Verificado sin mock: `VulnerabilitiesPanel` poblando las insignias de
severidad, y `ReconPanel` poblando ambas tablas (TLS y DNS, con datos
reales de sus propios dataclasses) y navegacion completa de
`MainWindow` por los 13 paneles, todo corrido con Qt en modo offscreen
sin excepciones. 315/315 tests en verde (igual que con el Dashboard, no
hay pruebas de UI automatizadas en este proyecto - la verificacion fue
funcional/manual).

## Post-roadmap: rediseno visual de Proxy y Crawler

Misma pasada, pedida explicitamente para estos dos paneles. Se
extrajo `make_card()` (antes una funcion privada duplicada dentro de
`recon_panel.py`) a `ui/widgets/cards.py`, para que Proxy y Crawler
usen la MISMA tarjeta en vez de reinventarla.

**Proxy**: "Control del proxy", "Reglas de interceptacion",
"Solicitudes interceptadas (pausadas)", "Trafico reciente" e "Historial
WebSocket" pasaron de ser secciones sueltas separadas por un `QLabel`
a tarjetas (`QFrame#Card`) independientes. El estado del proxy
("Detenido"/"Escuchando en...") paso de ser solo texto coloreado a una
pastilla con borde (mismo truco que ya uso el Dashboard: color segun
estado). La columna "Estado" del trafico reciente ahora se colorea
segun el codigo HTTP (verde 2xx, amarillo 4xx, rojo 5xx/error) con un
helper `_status_color()` compartido en el archivo. Todas las tablas del
panel (reglas, pausados, reciente, websocket) con filas alternadas.

**Crawler**: "Control del rastreo", "Escanear lo descubierto" y
"Superficie descubierta" (el arbol + detalle) tambien pasaron a
tarjetas. El estado del rastreo usa la misma pastilla con borde.
Contador nuevo "Paginas: N  Duplicados: N  Formularios: N" que se
actualiza en vivo con cada pagina que descubre el crawler (HTTP o
Playwright, ambos emiten al mismo `_add_tree_node`), en vez de tener
que contar las filas del arbol a ojo. La columna "Estado" del arbol
tambien se colorea por codigo HTTP, reusando el mismo criterio que
Proxy (duplicado como funcion local, ya que cada panel es independiente
y la logica es trivial).

Verificado sin mock: `ProxyPanel` construido y `CrawlerPanel` poblado
con paginas reales (una duplicada, con un formulario, con error 500)
confirmando que el contador cuenta bien, mas navegacion completa de
`MainWindow` por los 13 paneles - todo en modo offscreen sin
excepciones. 315/315 tests en verde.

## Post-roadmap: rediseno visual de Repeater e Intruder

Misma pasada, pedida explicitamente para estos dos. Esta vez se
encontraron DOS helpers duplicados identicos entre `proxy_panel.py` y
`crawler_panel.py` (`_status_color` y un `_status_pill_style` por
clase): se extrajeron a `ui/widgets/status_colors.py` y ambos paneles
pasaron a importarlos, en vez de que cada panel nuevo reinventara el
mismo calculo de color por tercera vez.

**Repeater**: el historial de cada pestana (`RepeaterRequestTab`, el
widget real detras del panel) quedo en su propia tarjeta, con la
columna Estado coloreada por codigo HTTP; la barra de controles del
panel (nueva pestana/duplicar/comparar) tambien. Ademas,
`HttpResponseViewer` - el visor de respuesta COMPARTIDO que usan tanto
Repeater como Intruder - ahora colorea su linea de estado
("HTTP 200 | 15ms | 123 bytes") segun el resultado, asi que la mejora
se ve en los dos paneles a la vez sin tocar dos veces el mismo calculo.

**Intruder**: "Solicitud base", "Posiciones de ataque", "Configuracion
del ataque" y "Resultados" en sus propias tarjetas; el estado del
ataque con la misma pastilla con borde que ya usan Proxy/Crawler. La
mejora mas util: la columna "Longitud" de los resultados ahora resalta
en amarillo y negrita las filas cuya longitud de respuesta NO es la mas
comun del ataque (`_highlight_length_anomalies`, corrido al terminar el
ataque) - el truco clasico de Burp Intruder para encontrar la respuesta
"interesante" entre cientos sin tener que leerlas una por una.

Verificado sin mock: `IntruderPanel` poblado con 4 resultados reales (3
de la misma longitud, 1 distinta) confirmando que SOLO la longitud
distinta queda coloreada tras `_on_finished`, mas `RepeaterPanel`
construido y navegacion completa de `MainWindow` por los 13 paneles -
todo en modo offscreen sin excepciones. 315/315 tests en verde.

## Post-roadmap: rediseno visual de API Security, Autenticacion e Informes

Ultima pasada del rediseno: con esto, los 13 paneles comparten el mismo
lenguaje visual (tarjetas, pastillas de estado, colores por severidad y
por codigo HTTP).

Se extrajo la tabla Campo/Valor de Recon (`_kv_table`/`_set_kv_rows`) a
`ui/widgets/kv_table.py` porque ahora la usan tambien API Security. Se
agrego `method_color()` a `ui/widgets/status_colors.py` (lectura azul,
creacion verde, modificacion amarillo, borrado rojo).

**API Security**: OpenAPI, REST y GraphQL en tarjetas. Los metodos de la
tabla de endpoints van coloreados por tipo; un endpoint sin esquema de
seguridad declarado muestra "(ninguno)" en amarillo en vez de una celda
vacia. En la vista de cobertura, "Documentado: NO" se marca en rojo como
"endpoint en la sombra" y "Probado: No" en amarillo. La sonda GraphQL
paso de texto plano a tabla, con la introspeccion habilitada en
amarillo. **Bug corregido de paso**: despues de "Comparar con HTTP
History", el codigo volvia a poner los encabezados de la vista de
endpoints (Resumen/Parametros/Seguridad) encima de los datos de
cobertura (Documentado/Probado) y agregaba una 5ta columna vacia - las
columnas quedaban mal rotuladas. Ahora cada vista pone sus propios
encabezados.

**Autenticacion**: perfiles, verificacion de sesion y comparacion de
permisos en tarjetas. El resultado de la sesion es una pastilla (rojo
expirada/error, verde sin rechazo). La comparacion de permisos paso de
un bloque de texto a una tabla lado a lado (Perfil A | Perfil B: codigo
HTTP coloreado, tamano, cuerpos identicos) mas un veredicto en pastilla
(rojo si hay diferencia de autorizacion).

**Informes**: nueva tarjeta "Contenido actual del proyecto" con el total
de hallazgos y la fila de insignias de severidad, que se refresca cada
vez que se entra al panel (`showEvent`), para ver que va a entrar en el
informe antes de exportarlo. El comparador de escaneos paso de texto
plano a cuatro contadores en pastilla (Nuevos rojo, Corregidos verde,
Cambios de severidad amarillo, Persistentes gris) mas una tabla
ordenable Cambio | Severidad | Titulo | Metodo/URL.

Verificado sin mock: los tres paneles poblados con resultados reales de
sus propios dataclasses, y el comparador corrido de punta a punta contra
un informe JSON realmente exportado de un proyecto real (detecto 1 nuevo
y 1 persistente, correcto), mas navegacion completa de `MainWindow` por
los 13 paneles en modo offscreen sin excepciones. 315/315 tests en
verde.

## Post-roadmap: identidad visual propia (VulnForgeTH), iconos y logo 3D

Pedido explicito: que cada pestana tenga su icono, que la herramienta
NO se parezca graficamente a Burp Suite, renombrarla a VulnForgeTH,
pasar el azul a morado/cian y hacer el logo principal en 3D.

**Diferencias deliberadas con Burp** (naranja, fondo gris claro, dos
filas de pestanas horizontales arriba): barra lateral vertical con la
marca, secciones agrupadas por etapa del trabajo (PRINCIPAL / TRAFICO /
ATAQUE / ANALISIS / SALIDA), un icono propio por panel, paleta de marca
cian (#22d3ee) -> morado (#a855f7) sobre azul noche, pestanas tipo
"pastilla", scrollbars finas y un bloque de "Proyecto activo" al pie de
la barra (con aviso si es laboratorio local). El naranja queda solo
para la severidad "alta" (significado, no marca).

**Iconos** (`ui/icons.py`): 13 iconos de trazo en SVG dibujados para este
proyecto (no copiados de ningun set de terceros, sin problemas de
licencia), renderizados en tiempo de ejecucion con QtSvg, con version
normal y seleccionada. **Logo 3D**: gema hexagonal con bisel de 6 caras
iluminadas desde arriba-izquierda, cara interior hundida, V en relieve
con sombra y brillo, chispa con halo y sombra de apoyo - todo con
degradados, porque QtSvg implementa SVG Tiny 1.2 (sin filtros de
desenfoque). `tools/generate_icon.py` arma `assets/vulnforge.ico` (7
tamanos, PNG dentro de ICO, sin dependencias extra) y el `.spec` lo usa
como icono del ejecutable.

**Navegacion**: cada fila de la barra guarda en `UserRole` el panel al
que lleva; las cabeceras de seccion no son seleccionables. El orden
visual ya no tiene que coincidir con el del `QStackedWidget`.

**Renombre a VulnForgeTH**: titulo de la ventana, marca de la barra,
nombre de la app, ejecutable (`VulnForgeTH.exe`,
`VulnForgeTH.spec`), driver SARIF, textos de informes, nombre
del certificado CA del proxy (solo afecta a CAs nuevas: una CA ya
generada se sigue cargando desde disco) y documentacion. El paquete
interno de Python sigue siendo `vulnforge` (no se ve, y renombrarlo
romperia imports sin beneficio).

**Bugs reales encontrados al revisar capturas con las fuentes reales**
(Qt offscreen + `QT_QPA_FONTDIR=C:/Windows/Fonts`, no solo pruebas sin
ver la pantalla): (1) Vulnerabilidades forzaba ~1640px de ancho minimo
(la ventana no bajaba de 1872px y no entraba en una notebook de 1366):
la barra de botones + opciones paso a dos filas, y Crawler (1184px)
igual; minimo de la ventana ahora 1129px. (2) Las casillas de los
checkbox casi no se veian sobre el fondo oscuro: se dibujan
explicitamente en el tema. (3) El grafico de severidad tenia todas las
barras del mismo color, "Critica" abajo y el eje repetia numeros
("0 0 1 1 2"): ahora un `QBarSet` por severidad (serie apilada) con su
color, Critica arriba, ejes oscuros y marcas siempre enteras.

Verificado: capturas reales de Dashboard, Vulnerabilidades y Repeater
revisadas; navegacion por los 13 paneles; el ejecutable recompilado
abre, responde y muestra el icono 3D (extraido del `.exe` y revisado).
314 tests en verde + 1 saltado (la prueba de NVD real, cuando el
servicio publico no responde).

### Degradado de marca en toda la interfaz

El usuario senalo (con captura) que el cian+morado del logo solo estaba
en el logo y en algunos detalles. Ahora el degradado cian -> morado del
logo esta en: la barra lateral (fondo cian arriba -> morado abajo, linea
de degradado en el borde derecho y bajo la marca), los botones, la
fila seleccionada y el hover de la navegacion, el bloque de proyecto
activo, el subrayado de cada titulo de pagina (texto en cian: Qt no
aplica degradados al texto de un QLabel, comprobado en captura), bordes
y tinte de fondo de todas las tarjetas, encabezados de tablas,
pestanas, separadores, scrollbars y la barra de estado.

**Barra de titulo de Windows**: salia blanca (la dibuja Windows, no Qt).
`ui/win_titlebar.py` usa `DwmSetWindowAttribute` para ponerla en modo
oscuro y, en Windows 11, con el color de fondo de la app, texto claro y
borde morado. Verificado en el `.exe` real leyendo el atributo con
`DwmGetWindowAttribute` (modo oscuro = 1). Fuera de Windows o en
plataforma offscreen no hace nada; si un atributo no esta soportado,
la llamada solo devuelve error y no rompe el arranque.

**Bug corregido**: en el Dashboard sin hallazgos, el titulo "Hallazgos
por severidad" quedaba flotando a mitad de la tarjeta (Qt repartia el
alto entre el titulo y el mensaje porque el grafico estaba oculto).
Ahora el mensaje toma el espacio pero alineado arriba.

## Post-roadmap: brechas DONDE SUPERAR a Burp/ZAP, ronda 3

Clasificacion OWASP Top 10/CWE por hallazgo, reverificacion
(retest), perfiles de escaneo con nombre y evidencia con capturas de
pantalla ya quedaron documentados en commits anteriores de esta ronda.
A continuacion, el primero de los 4 elegidos para seguir superando a
Burp:

### Exportar hallazgos a tickets de GitHub/Jira

Boton "Crear ticket" en el detalle de un hallazgo (Vulnerabilidades):
crea un Issue de GitHub o de Jira Cloud sin salir de la app, y deja una
nota en el hallazgo con el enlace, pero solo si el ticket se creo con
exito (si falla, no se escribe nada - evita notas falsas).

- `core/integrations/credential_store.py`: credenciales de GitHub/Jira
  cifradas en disco con Fernet (`~/.vulnforge/integrations.enc`, clave
  en `~/.vulnforge/secret.key`, permisos 0600 en la clave cuando el
  sistema de archivos lo soporta). Nunca texto plano, nunca dentro del
  `.vfproj` del proyecto (que se puede compartir/enviar al cliente).
- `core/integrations/tickets.py`: `create_github_issue` (POST
  `/repos/{owner}/{repo}/issues`, Bearer token) y `create_jira_issue`
  (POST `{base}/rest/api/3/issue`, Basic auth email+API token -nunca
  la contrasena real de la cuenta-, descripcion convertida a Atlassian
  Document Format porque la API v3 de Jira Cloud no acepta texto
  plano/Markdown). Ambos reciben un `transport` inyectable: las
  pruebas usan `httpx.MockTransport` para verificar la URL exacta, los
  headers de autenticacion y el cuerpo del request, sin tocar la red
  ni necesitar una cuenta real de GitHub/Jira (esas credenciales las
  tiene que poner y probar el usuario con su propia cuenta).
- `project_manager.create_ticket_for_finding`: orquesta la llamada;
  `append_finding_note`/`_append_note` (refactorizado) agregan la nota
  solo en el camino de exito.
- `ui/dialogs/integrations_dialog.py` + seccion nueva en
  `vulnerabilities_panel.py` (combo de servicio, boton "Crear ticket",
  boton "Configurar..."), con su propio `QThread`
  (`_CreateTicketWorker`) para no bloquear la UI mientras se contacta
  la API.

Nota de alcance: esta llamada es a un servicio de referencia/ticketing
de terceros (GitHub/Jira), no al objetivo auditado, asi que el
`ScopeManager` no aplica aqui - mismo criterio ya usado para la
correlacion CVE contra NVD.

Probado: 7 tests de `credential_store` (cifrado, roundtrip, archivo
corrupto, aislamiento por nombre de servicio), 8 de `tickets`
(forma del request de GitHub y Jira, parseo de exito, error HTTP
reportado sin lanzar excepcion, error de red reportado sin lanzar
excepcion, ADF valido, URL base con/sin barra final), 5 de
`project_manager` (nota solo en exito, sin nota en fallo, servicio
desconocido lanza `ValueError`, hallazgo inexistente devuelve `None`).
Suite completa: 429 passed (1 fallo preexistente y no relacionado: a
este entorno le falta el binario de Chromium que usa Playwright para
el crawler con navegador real).

### Calculadora de CVSS 3.1 integrada

Segundo elegido de esta ronda: una calculadora de CVSS 3.1 (Base
Score) por hallazgo, integrada en el panel (no un link externo a la
calculadora de FIRST.org como hace Burp).

- `core/cvss.py`: formula oficial de CVSS 3.1 implementada a mano
  (sin libreria de terceros), validada contra vectores de referencia
  conocidos: el patron de Log4Shell (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  da 9.8, el mismo con `S:C` da 10.0, y los limites de cada banda de
  severidad (Ninguna/Baja/Media/Alta/Critica) se probaron uno por uno.
- En el detalle del hallazgo: un combo por metrica (AV/AC/PR/UI/S/C/I/A)
  con el puntaje/severidad/vector recalculados en vivo a cada cambio, y
  "Guardar CVSS" lo persiste.
- `models.py`: tabla nueva `finding_cvss_scores` en vez de una columna
  en `findings` (sin sistema de migraciones, `create_all` no altera
  tablas existentes; un `.vfproj` viejo sigue abriendo igual).
- El vector guardado (si existe) aparece en el informe PDF, junto a la
  linea de clasificacion OWASP/CWE de cada hallazgo.

Probado: 20 tests de la formula, 6 de persistencia (incluye sobrevivir
a reabrir el proyecto), smoke test offscreen del panel. Suite completa:
455 passed.

### Tendencia de hallazgos entre escaneos

Tercer elegido: el comparador de informes existente (seccion 14) solo
compara dos informes exportados a la vez. Ahora el Dashboard tambien
muestra la evolucion COMPLETA: un punto por cada escaneo (pasivo o
activo) corrido en el proyecto, con la cantidad de hallazgos de cada
severidad en ese momento.

- `scan_snapshots` (tabla nueva, mismo motivo que `finding_cvss_scores`:
  sin migraciones, no se agregan columnas a tablas existentes):
  desglose por severidad como JSON + fecha/hora.
- Se graba automaticamente al terminar un escaneo pasivo o activo (no
  un boton aparte que el analista se puede olvidar de apretar).
- Grafico de lineas en el Dashboard (una linea por severidad, mismos
  colores que el grafico de barras existente); con menos de 2 escaneos
  corridos se explica que hace falta en vez de mostrar un grafico
  vacio.

Probado: 5 tests de persistencia/orden/aislamiento por proyecto, smoke
test offscreen del Dashboard con 2 escaneos reales. Suite completa:
460 passed.

### Comparador de respuestas generalizado a todo el HTTP History

Cuarto y ultimo elegido de esta ronda: el comparador de respuestas que
ya existia (seccion 5, dialogo del Repeater) solo comparaba entre
pestanas del Repeater. Ahora HTTP History completo (Proxy, Crawler,
Repeater, manual - todo el trafico del proyecto) tiene su propio
comparador: se seleccionan 2 filas cualesquiera de la tabla (Ctrl+clic)
y se compara estado, encabezados y cuerpo.

- `response_diff.compare_entries` ya era duck-typed (nunca dependio de
  verdad de `RepeaterEntry`); se generalizo el unico punto que SI
  asumia su forma (`entry.label`, que `HttpTransaction` no tiene) para
  armar un identificador propio con id/metodo/URL cuando no existe.
- Dialogo nuevo (`history_compare_dialog.py`) que recibe directamente
  las 2 transacciones ya elegidas en la tabla de HTTP History.
- Boton "Comparar 2 seleccionadas" en el panel HTTP History.

Probado: 2 tests nuevos de `compare_entries` con objetos que imitan a
`HttpTransaction` (sin `.label`) para confirmar que quedo generalizado
y no silenciosamente atado al Repeater; los 5 tests existentes del
comparador siguen pasando sin tocarlos. Smoke test offscreen del panel
real con 2 transacciones guardadas. Suite completa: 462 passed.

### Resultado (ronda 3)

Los 4 elegidos por el usuario para seguir superando a Burp quedaron
completos: exportar a tickets de GitHub/Jira, calculadora de CVSS 3.1
integrada, tendencia entre escaneos (no solo 2 a la vez) y comparador
de respuestas generalizado a todo el HTTP History. 462 tests en verde
(1 deseleccionado: fallo preexistente y no relacionado por falta del
binario de Chromium de Playwright en este entorno).

**Probado contra GitHub real** (cuenta y token del usuario, repo
`kdea1/Aldakaer-osinth`): el ticket se creo de verdad
(`https://github.com/kdea1/Aldakaer-osinth/issues/2`). Se encontro y
corrigio un problema de usabilidad: el resultado solo se mostraba en
el `status_label` de arriba del todo del panel (lejos del boton
"Crear ticket"), facil de no ver; ahora ademas aparece un QMessageBox
de confirmacion con el link.

## Post-roadmap: grafo visual de cadenas de ataque

Las cadenas de ataque (seccion de analisis cruzado) solo se mostraban
como texto con flechas ASCII. Ahora ademas se dibujan como un grafo
real -un nodo por hallazgo, conectado con flechas, terminando en un
nodo de impacto, coloreado por severidad- usando QGraphicsView/Scene
(ya viene con PySide6, sin dependencias nuevas). Ningun escaner
"profesional" (Burp/ZAP/Caido) muestra esto como grafo.

- `core/chains/graph_layout.py`: arma filas/nodos a partir de las
  `AttackChain` ya detectadas, sin Qt (logica pura, mismo criterio que
  el resto de `core/`: probada con pytest normal sin QApplication).
- `ui/widgets/attack_chain_graph.py`: traduce esas filas a
  QGraphicsItem (cajas, flechas con punta, color por severidad).

Probado: 7 tests de `graph_layout`, smoke test offscreen del panel con
una cadena XSS+cookie detectada de verdad. Suite completa: 469 passed.

315/315 tests en verde; ejecutable recompilado, abierto y verificado.

## Post-roadmap: revision de "que le falta" y Match & Replace

Antes de proponer features nuevas se reviso el codigo existente: 4 de
las 5 ideas candidatas (Intruder/fuzzer, scanner activo SQLi/XSS/SSRF,
analisis TLS/certificados, export de informe PDF/HTML/JSON/CSV/SARIF +
comparacion con informe anterior) **ya estaban implementadas y
funcionando** (115 tests de esas areas, todos en verde) - la unica
pieza real que faltaba era Match & Replace.

**Match & Replace**: reglas persistentes (por proyecto, tabla nueva
`proxy_match_replace_rules`) que MODIFICAN automaticamente cada
solicitud/respuesta que pasa por el proxy -header, cuerpo o URL- sin
pausar nada, a diferencia de las reglas de interceptacion que ya
existian. Caso de uso tipico: inyectar un header de autorizacion en
cada request sin repetirlo a mano en Repeater.

- `core/proxy/match_replace.py`: motor puro (sin Qt) con
  `MatchReplaceEngine` thread-safe para compartir entre el proxy (un
  hilo por conexion) y la UI; regex invalida o cuerpo binario no
  tumban la conexion, simplemente se ignora esa regla.
- Enganchado en `ProxyServer`: se aplica a la solicitud antes de la
  interceptacion, y a la respuesta real del servidor antes de su
  propia pausa.
- Tarjeta nueva en el panel Proxy para agregar y ver las reglas.

Probado con un test de integracion real: servidor HTTP de laboratorio
+ ProxyServer real, confirmando que el servidor recibe el header
`Authorization` ya reescrito por la regla (no solo la funcion aislada
hace lo esperado). Mas 12 tests unitarios del motor. Suite completa:
482 passed (1 fallo preexistente y no relacionado, por falta del
binario de Chromium de Playwright en este entorno).

## Post-roadmap: cerrar gaps hacia "nivel profesional" (WebSocket, OAuth2, CLI)

A pedido explicito del usuario ("que sea lo mas profesional posible"),
se identificaron 3 gaps concretos y construibles (se descartaron 3
mas por no ser gaps puntuales: firma de codigo/instalador es una
decision de costo/negocio, no de codigo; escala masiva de trafico
exigiria reescribir el proxy a un modelo async; colaboracion
multiusuario en tiempo real es un proyecto en si mismo).

### WebSocket: pausar y editar un frame de datos en vuelo

Limitacion documentada desde el post-roadmap de WebSocket (ronda 2):
solo se capturaba trafico, nunca se podia pausar un mensaje para
editarlo antes de relayarlo, a diferencia de HTTP. Nuevo
`WebSocketInterceptionController` (mismo patron que el de HTTP) pausa
SOLO frames de datos (texto/binario) - deliberadamente nunca
close/ping/pong, para no colgar el protocolo a mitad de un cierre.
`_build_frame` reconstruye el frame editado respetando el enmascarado
que exige RFC 6455 (cliente->servidor enmascarado, servidor->cliente
sin mascara); el relevo normal sigue copiando bytes crudos tal cual.

Probado con el servidor WS de laboratorio real (su propio handshake +
eco) atravesando el ProxyServer real: el servidor recibe de verdad el
payload YA EDITADO (se confirma porque su eco devuelve el texto
editado, no el original), y un frame descartado nunca llega sin romper
la conexion. 10 pruebas nuevas.

### OAuth2/OIDC asistido (Client Credentials + Authorization Code/PKCE)

Limitacion documentada desde la Fase 9: el analista tenia que obtener
el token a mano y pegarlo en el perfil. Dos flujos nuevos en
`core/auth/oauth_flow.py` que rellenan el campo "Valor" del formulario
de perfil existente (tipo bearer), sin duplicar persistencia:

- **Client Credentials**: maquina a maquina, una sola solicitud POST,
  sin navegador ni humano.
- **Authorization Code + PKCE**: SI hay un humano, pero el modulo
  NUNCA ve su contrasena - abre su navegador REAL en la URL de
  autorizacion (ahi inicia sesion el mismo) y solo levanta un listener
  local de un solo uso (`RedirectCapture`) para el redirect con el
  `code`; lo unico automatizado es canjear ese code por un token
  (`client_id`/`client_secret` de la aplicacion, no credenciales del
  usuario), con `state` anti-CSRF verificado.

Probado: Client Credentials con `httpx.MockTransport` (igual que
`core.integrations.tickets`). Authorization Code de punta a punta con
un listener local REAL - `open_browser` se sustituye por una funcion
que actua como "el navegador", conectandose por socket crudo al
`redirect_uri` (confirma que el code/state viajan de verdad por la
red), incluyendo state no coincidente (rechazado) y denegacion del
Authorization Server. 12 pruebas nuevas.

### Modo CLI/headless para pipelines de CI

Gap real: no habia forma de usar la herramienta sin abrir la interfaz
grafica. `python -m vulnforge.cli` (nuevo) NO genera trafico nuevo por
su cuenta - opera sobre un `.vfproj` que ya tiene historial capturado
(Proxy/Repeater/Crawler en una sesion interactiva previa) y reutiliza
integramente los metodos ya probados de `OpenProject`
(`scan_history_passively`, `build_report`, etc. - cero logica
duplicada). Subcomandos: `init-project`, `add-scope`, `scan`
(--passive/--active/--custom-rules/--cve, cada uno opt-in explicito
como el resto de la herramienta), `report` (json/html/csv/sarif/pdf),
y `ci-gate` (--fail-on severidad, exit code 1 si hay algun hallazgo
igual o mas grave - la pieza pensada para romper un build de CI).

Probado con 10 pruebas que verifican tanto la salida como los efectos
reales (hallazgos persistidos, contenido real de los informes
exportados, codigo de salida de `ci-gate` en ambos sentidos: con y sin
hallazgos sobre el umbral), mas una corrida manual end-to-end real por
la terminal con `python -m vulnforge.cli` (no solo pytest).

### Resultado

514 tests en verde (1 deseleccionado: fallo preexistente y no
relacionado por falta del binario de Chromium de Playwright en este
entorno).

## Post-roadmap: analisis de JWT en el escaner pasivo

Profundiza el escaner pasivo con una clase de vulnerabilidad de uso
diario en pentest/bug bounty real que no estaba cubierta: JSON Web
Tokens mal configurados. `core/scanner/jwt_analysis.py` decodifica sin
verificar la firma (igual que haria un atacante) cualquier JWT que
aparezca en Authorization, Cookie, Set-Cookie o el cuerpo de la
respuesta ya capturados - no envia ninguna solicitud nueva.

Detecta: `alg="none"` (critico, confirmado por el propio header del
token), secreto HMAC debil/adivinable CONFIRMADO por re-firma real
contra una lista corta de errores documentados publicamente (no un
diccionario de fuerza bruta generico) comparando bytes exactos de la
firma - nunca una sospecha, siempre una coincidencia bit a bit. Tambien
`exp` ausente (bajo, informativo), token vencido todavia circulando
(medio, potencial - no se confirma activamente que el servidor lo
acepte) y claims con nombre sensible en el payload (medio, potencial -
el payload de un JWT es base64, no cifrado). Registrada en
`scanner/passive/rules.ALL_RULES`: corre automaticamente en cada
escaneo pasivo existente, sin tocar la UI.

13 pruebas nuevas con tokens construidos en el propio test (HMAC real,
sin libreria de JWT externa): alg=none, secreto debil confirmado,
secreto fuerte no marcado como debil (evita falsos positivos),
exp ausente/futuro/vencido, claim sensible, deteccion en Cookie/
Set-Cookie/body ademas de Authorization, y deduplicacion cuando el
mismo token aparece en varios lugares de la misma transaccion.

### Resultado

527 tests en verde (1 deseleccionado: fallo preexistente y no
relacionado por falta del binario de Chromium de Playwright en este
entorno).

## Post-roadmap: encabezado y dialogo "Acerca de"

A pedido explicito del usuario: el encabezado de la barra lateral
mostraba "by AldaKaer · vX.Y.Z"; ahora solo muestra la version (el
nombre "VulnForgeTH" ya estaba arriba, en el wordmark). Se agrego un
boton "?" junto al logo que abre `ui/dialogs/about_dialog.py`, un
dialogo nuevo con version, creador (Ernesto Lopez) y un resumen
completo de todo lo que trae la herramienta (proxy, escaneres,
reconocimiento, API/autenticacion, informes, CLI), organizado por
categoria - para que cualquiera que abra la app por primera vez vea de
un vistazo que no es una maqueta, sin tener que leer este documento.

Verificado con un smoke test offscreen: `AboutDialog` y `MainWindow` se
instancian correctamente con el boton nuevo cableado. 527 tests en
verde (sin pruebas pytest nuevas para este cambio: es puramente visual
y este proyecto no tiene fixture de QApplication para pytest, sigue el
mismo criterio que el resto de las verificaciones de UI).

## Post-roadmap: eliminar "AldaKaer" de toda la app, y rendimiento del proxy

A pedido explicito del usuario, dos cambios mas:

**Rebrand completo**: no alcanzaba con sacar "by AldaKaer" del
encabezado - el nombre seguia en el titulo de la ventana, el dialogo
Acerca de, el asistente de nuevo proyecto, el certificado CA local,
los informes PDF/SARIF, el nombre del paquete (`pyproject.toml`), el
`.spec` de PyInstaller (ahora `VulnForgeTH.spec`, el ejecutable se
llama `VulnForgeTH.exe`) y la documentacion. Se reemplazo en todo el
codigo fuente, README y docs (se dejaron sin tocar las referencias
historicas de este mismo ROADMAP que describen el nombre que HABIA
antes del cambio, y el repo real del usuario en GitHub
`Aldakaer-osinth`, que es un dato externo, no branding de la app). De
paso se corrigio el boton "Acerca de" agregado en la entrega anterior:
el "?" no se veia porque el padding generico de `QPushButton`
(7px 16px) no entraba en un boton fijo de 24x24 y recortaba el texto;
se agrego una regla `#AboutButton` con padding 0 y se subio el tamano
a 26x26.

**Reutilizar conexiones en el Proxy**: se encontro un problema de
rendimiento real al revisar la limitacion de "no escala a trafico
masivo" - el proxy creaba un `httpx.Client` NUEVO (y por lo tanto una
conexion TCP/TLS nueva) por CADA solicitud que reenviaba, sin
reutilizar nada entre peticiones al mismo host. `ProxyServer` ahora
crea un unico `httpx.Client` en `start()` (con `httpx.Limits`: 200
conexiones totales, 100 keep-alive, 30s de expiracion), compartido
entre todos los hilos de conexion, y lo cierra en `stop()`. No es la
reescritura completa a un modelo async (eso seguiria haciendo falta
para trafico realmente masivo, sigue fuera de alcance), pero es una
mejora de rendimiento real y medible sin ese costo.

Probado: un test de integracion con un servidor de laboratorio HTTP/1.1
con keep-alive real que cuenta conexiones TCP NUEVAS (no solicitudes)
confirma que 3 solicitudes desde 3 conexiones cliente->proxy SEPARADAS
viajan las 3 sobre la MISMA conexion hacia el servidor real (antes de
este cambio hubieran sido 3 conexiones nuevas). 529 tests en verde (1
deseleccionado: fallo preexistente y no relacionado por falta del
binario de Chromium de Playwright en este entorno).

## Post-roadmap: instalador real con Inno Setup

Ultima limitacion atacable de la lista ("sin instalador"): ademas de
la carpeta portable (zip) que ya existia, `installer/VulnForgeTH.iss`
genera un instalador `.exe` tradicional con Inno Setup - accesos
directos, desinstalador registrado en "Agregar o quitar programas",
instalacion por usuario sin pedir privilegios de administrador
(`PrivilegesRequired=lowest`, con opcion de elegir "para todos los
usuarios" en el dialogo).

No incluye firma digital (seguiria requiriendo comprar un certificado
de firma de codigo - decision de costo, no de codigo, como ya se
documento para el `.exe` suelto en la Fase 14).

Verificado de punta a punta, no solo "compilo sin errores": instalacion
silenciosa real (`/VERYSILENT /SUPPRESSMSGBOXES`) en una carpeta de
prueba, confirmando que el `.exe` instalado abre la ventana principal
de verdad (titulo via `Get-Process`), y desinstalacion silenciosa real
que borra la carpeta por completo - sin tocar nunca `~/.vulnforge/`
(proyectos, CA local, logs).

## Post-roadmap: "mas profundidad, mas avanzado" - 3 clases nuevas

A pedido explicito del usuario de seguir profundizando, se agregaron 3
clases de vulnerabilidad/tecnica reales que no estaban cubiertas,
revisando primero el codigo para no repetir nada que ya existiera (ver
el post-roadmap anterior sobre esa misma disciplina).

### Condiciones de carrera

La pieza mas "avanzada" de esta ronda: ningun escaner integrado trae
esto de fabrica - Burp necesita la extension Turbo Intruder.
`core/scanner/race_condition.py` dispara la MISMA solicitud N veces en
paralelo (sin mutar parametros), sincronizando los hilos con
`threading.Barrier` para salir lo mas simultaneo posible. Honesto en
su propio docstring sobre que esto NO es un single-packet attack real
(un unico paquete TCP pipeleado) - es una aproximacion con N conexiones
normales, documentada como tal, pero suficiente para exponer la
mayoria de ventanas de carrera reales (cupones de un solo uso, limites
de retiro/canje).

Heuristica de deteccion: 2+ respuestas 2xx con cuerpo equivalente para
la MISMA operacion se marca "potencial" (nunca "confirmado" - exige
revision manual del estado real: saldo, stock, cupon usado). Exige
`confirm_mutating=True` explicito para metodos no idempotentes (mismo
patron que `include_mutating_methods` del escaner activo). Boton nuevo
en HTTP History ("Probar condicion de carrera", opera sobre 1
transaccion seleccionada).

Probado con un servidor de laboratorio real con un "cupon de un solo
uso" deliberadamente vulnerable (verifica-luego-marca con ventana) y
su contraparte segura (verifica-y-marca atomico bajo lock): deteccion
real confirmada desde el lado del servidor (contando canjes reales,
no solo codigos de respuesta), cero falsos positivos contra el seguro.

### Open Redirect

Nueva regla activa: prueba 4 variantes de payload (URL completa,
protocol-relative `//`, barra simple `https:/` -bypass comun de
validadores con regex floja- y backslash `/\`) contra un host bajo el
TLD reservado `.invalid` (RFC 2606, nunca resuelve de verdad), para no
apuntar nunca a un tercero real. Confirma si el 3xx devuelto trae ese
host en el `Location`. Probado contra un servidor de laboratorio con
un endpoint que redirige ciegamente (vulnerable) y su contraparte con
lista blanca de rutas permitidas (segura).

### Subdomain Takeover

Profundiza el modulo DNS & Assets (Fase 13): reconoce un CNAME hacia
~15 proveedores externos comunes (S3, GitHub Pages, Heroku, Azure,
Fastly, Shopify, etc.) y confirma el indicio via una huella de texto
publica y documentada de "recurso no reclamado" en la respuesta HTTP
real - NUNCA intenta registrar el recurso en el proveedor externo (esa
accion contra un tercero queda deliberadamente fuera de alcance).
Confianza `high_confidence`, no `confirmed`. Boton nuevo en el panel
Recon, reusando el campo de dominio de la seccion DNS.

### Resultado

549 tests en verde (1 deseleccionado: fallo preexistente y no
relacionado por falta del binario de Chromium de Playwright en este
entorno).

## Post-roadmap: fix de layout en el Proxy + white-label de informes

### Fix: botones Forward/Drop estirados a todo el ancho

Reportado por el usuario con una captura de pantalla: los botones
Forward/Drop (interceptacion HTTP y la de WebSocket agregada en la
ronda anterior) se veian como barras enormes ocupando casi todo el
ancho de la tarjeta. Diagnosticado SIN necesitar ver la pantalla: un
script offscreen (`QT_QPA_PLATFORM=offscreen` + `processEvents`) midio
el tamano REAL de los widgets y confirmo `forward_btn` en 680px de
ancho (vs. su `sizeHint` real de 98px) - a `decision_row`/
`ws_decision_row` (QHBoxLayout con solo esos 2 botones) les faltaba un
`addStretch()` final, asi que Qt repartia todo el espacio sobrante
entre los dos botones en vez de dejarlos en su tamano natural.
Verificado con la misma tecnica (midiendo, no mirando): los 4 botones
quedaron en su `sizeHint` exacto.

### White-label en informes PDF (primera pieza de "opciones pro")

A pedido explicito del usuario de pensar que agregar que sea
realmente "pro": un freelancer o consultora que usa la herramienta
para auditar y despues le entrega/factura el informe a SU PROPIO
cliente ahora puede reemplazar el logo, nombre y color de VulnForgeTH
por los suyos en el PDF.

- `core/reports/branding.py`: `ReportBranding` (firm_name, logo_path,
  accent_color, footer_text, contact_email) persistida en
  `~/.vulnforge/branding.json` - fuera de cualquier proyecto, porque
  una consultora usa la misma marca en todas sus auditorias. Sin
  configurar (todo vacio) el comportamiento no cambia ni un bit: sigue
  siendo 100% VulnForgeTH - estrictamente opt-in.
- `core/reports/pdf.py`: logo propio (PNG/JPG) dibujado en vez de la
  gema si se configura, cayendo silenciosamente al logo por defecto si
  el archivo no se puede leer; nombre/color de acento/texto de pie
  aplicados en portada y encabezado de cada pagina.
- Boton "Configurar marca (white-label)..." en el panel Informes, con
  un dialogo para los 5 campos y volver a la marca de VulnForgeTH.

Probado: round-trip de guardado/carga del JSON (incluyendo archivo
corrupto, que no rompe nada), y el PDF real dibujado contra un canvas
FALSO que graba cada llamada - confirma que con branding configurada
el nombre/color/footer cambian de verdad en lo que se dibuja, y sin
branding se mantienen los valores de VulnForgeTH exactos que habia
antes.

### Resultado

560 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado; 1 test de red omitido automaticamente, normal sin
conectividad en este entorno de build).

## Post-roadmap: auditoria completa de botones + Proxy comprimido

A pedido explicito del usuario de revisar TODAS las pestanas por el
mismo tipo de problema (no solo el Proxy), se escribio
`tools/audit_button_stretch.py`: instancia los 13 paneles y 2 dialogos
simples de la app, los agranda a 2560x1440 (pantalla completa tipica),
y mide el ancho REAL de cada `QPushButton` contra su `sizeHint` - la
misma tecnica de diagnostico offscreen de la entrega anterior, sin
necesitar ver la pantalla.

Encontro 2 casos mas del mismo patron (QHBoxLayout/QVBoxLayout sin
`addStretch()` final):
- **IntruderPanel**: "Cargar diccionario integrado" (907px vs 350px de
  sizeHint) - faltaba `addStretch()` en `builtin_row`.
- **ProjectsPanel**: "Abrir proyecto seleccionado" (2538px vs 338px) -
  estaba agregado directo a un QVBoxLayout (que da el ancho completo a
  sus hijos por defecto); se envolvio en su propio QHBoxLayout con
  `addStretch()`.

Segunda corrida del script: 0 botones con ancho anormal en los 15
paneles/dialogos auditados.

### Fix adicional: el panel Proxy quedaba comprimido (editor inusable)

El usuario mando otra captura mostrando un problema distinto y mas
sutil: el editor de la solicitud pausada (metodo/URL/headers/body) se
veia como una franja casi invisible. Causa real: el panel Proxy
acumulo 7 tarjetas (control, reglas de interceptacion, Match &
Replace, pausados+editor, historial reciente, interceptar WebSocket,
historial WebSocket) en un `QVBoxLayout` sin `QScrollArea`. Sin
scroll, Qt comprime cada tarjeta para que todas entren en la altura
visible de la ventana, y el editor -el que mas espacio util
necesita- quedaba con apenas ~126px de alto (medido offscreen).

Se envolvio el contenido del panel en una `QScrollArea`
(`setWidgetResizable(True)`) y se le dio al splitter de "Solicitudes
pausadas" una altura minima de 420px. Verificado con la misma tecnica
de medicion (sin ver la pantalla): `exchange_editor` paso de 126px a
348px de alto con una ventana de 1920x1040.

### Resultado

561 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: monitoreo continuo (segunda pieza de "opciones pro")

Primera pieza fue el white-label de informes (entrega anterior);
segunda: `python -m vulnforge.cli monitor`, pensado para correr SIN
supervision en un horario programado (ej. una tarea diaria de
Windows/cron) - re-escanea, compara contra la corrida anterior
guardada como JSON junto al proyecto, y si aparece algo NUEVO avisa
por un webhook (Slack/Discord/generico) sin que nadie tenga que abrir
la app. Esta herramienta NUNCA registra ella misma esa tarea
programada en el sistema - queda documentado en el propio `--help`
que es una decision del usuario, no algo que se haga por su cuenta.

- `core/monitoring/webhook.py`: `send_webhook_notification` - una
  sola solicitud POST (no pasa por `ScopeManager`: es un servicio de
  notificacion que el usuario configuro, igual que
  `core.integrations.tickets` o `core.auth.oauth_flow`). Nunca lanza
  excepcion: un webhook caido se reporta, no tumba la corrida.
- `cli.py`: subcomando `monitor` nuevo, reutiliza `_run_scans`
  (factorizado de `scan`), `build_report` y el `compare_scans` ya
  existente del comparador de informes (seccion 14) - cero logica de
  diff duplicada. Primera corrida crea la base de comparacion (exit
  0); corridas siguientes calculan el diff real y devuelven exit 1 si
  hay hallazgos nuevos, para que la tarea programada pueda reaccionar
  al codigo de salida.

Probado: 6 pruebas del webhook con `httpx.MockTransport` (formato
generico/Slack/Discord, truncado de lista larga, error HTTP, error de
red sin romper nada) + 7 pruebas de integracion de `monitor` sobre un
proyecto real (primera corrida vs. siguientes, deteccion real de
hallazgos nuevos al agregar una transaccion, webhook llamado/
fallando sin cambiar el codigo de salida, `--baseline` personalizado).
Mas una corrida manual end-to-end real por la terminal (no solo
pytest): primera corrida crea la base con 4 hallazgos reales, segunda
corrida tras agregar una pagina detecta los 4 hallazgos nuevos y
devuelve exit code 1.

### Resultado

574 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: CSRF, NoSQL Injection, Mass Assignment, Prototype Pollution

Cuatro clases de vulnerabilidad reales y de uso diario en bug bounty
que todavia no estaban cubiertas.

- **CSRF** (regla PASIVA, `core/scanner/csrf_analysis.py`): reutiliza
  el parser de formularios del Crawler (`html_parser.parse_html`) para
  detectar un formulario POST sin ningun campo con pinta de token
  anti-CSRF (csrf/token/authenticity/nonce/xsrf). Confianza siempre
  `potential` - un header personalizado agregado por JavaScript o el
  patron de doble cookie no se ven en el HTML estatico.
- **NoSQL Injection** (regla ACTIVA): boolean-based sobre una clausula
  `$where` de MongoDB (mismo patron que el boolean-based de SQLi ya
  existente). Documentado que NO cubre inyeccion de OPERADORES
  (`$ne`/`$gt`) sobre la estructura del JSON, que exigiria cambiar el
  tipo del valor, no solo su contenido.
- **Mass Assignment** (regla ACTIVA): agrega campos privilegiados
  (`isAdmin`, `role`, `verified`...) al cuerpo JSON de una escritura y
  confirma si el servidor los refleja de vuelta con el valor EXACTO
  enviado - confianza `high_confidence`.
- **Prototype Pollution** (regla ACTIVA): agrega una clave `__proto__`
  con un marcador unico y confirma si aparece reflejado en la
  respuesta (indicio de merge recursivo del lado del servidor sin
  proteger esa clave) - confianza `potential`, el impacto real
  depende de que mas lea esa propiedad contaminada.

**Bug real encontrado y corregido al agregar estas dos ultimas**: Mass
Assignment y Prototype Pollution costaban 1 sola solicitud cada una
(no iteran por punto de inyeccion, a diferencia de SQLi/XSS/etc.),
pero estaban ubicadas AL FINAL del orden de reglas del motor activo.
Con una transaccion de 2+ puntos, las reglas de arriba (que multiplican
su costo por cada punto) agotaban el presupuesto de solicitudes antes
de llegar a estas dos - se encontro con los tests nuevos (0 hallazgos
donde debia haber 1) y se corrigio moviendolas al PRINCIPIO del orden,
no inflando el presupuesto por defecto (que seguiria siendo insuficiente
para transacciones con muchos puntos de todos modos).

Probado: 6 tests de CSRF, 3 de NoSQLi, 4 de Mass Assignment (incluye
que exige `include_mutating_methods` igual que las demas reglas sobre
metodos no idempotentes) y 3 de Prototype Pollution, cada uno con su
servidor de laboratorio vulnerable + su contraparte segura para
descartar falsos positivos. La suite completa de reglas activas
existente (26 tests) sigue en verde tras el reordenamiento.

### Resultado

590 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: CRLF Injection, LDAP Injection y fix de la tabla angosta

Dos clases activas mas, mismo patron que las anteriores:

- **CRLF Injection / HTTP Response Splitting**: inyecta
  `\r\nX-Vulnforge-Crlf-Test: injected` en un punto y confirma si ese
  encabezado aparece de verdad en `response.headers` - evidencia
  fuerte (CONFIRMED) de que el servidor construye un encabezado de
  respuesta a partir de entrada del usuario sin filtrar saltos de
  linea.
- **LDAP Injection** (boolean-based, payloads con OR
  `)(|(objectClass=*`): a diferencia del boolean-based de SQLi/NoSQLi
  (AND-based, donde el payload "verdadero" preserva el comportamiento
  del baseline), aca es al reves - el payload "falso" es el que
  deberia parecerse al baseline, y el "verdadero" (OR siempre-
  verdadero) es el que deberia diferir. Se encontro este error de
  logica escribiendo el test de laboratorio (0 hallazgos donde debia
  haber 1) y se corrigio invirtiendo la comparacion para que coincida
  con la semantica real del payload OR, en vez de copiar ciegamente
  la comparacion AND-based de las reglas de arriba - otro recordatorio
  de que el test contra un servidor real (no solo "compila sin
  errores") es lo que expone estos errores de verdad.

**Fix de UI reportado por el usuario con una captura** (ventana
maximizada): en el panel Vulnerabilidades, la tabla de hallazgos (8
columnas) y el panel de detalle viven en un `QSplitter` horizontal que
por defecto le daba a la tabla un ancho minusculo (190px de 1920,
apenas alcanzaba para 2-3 columnas). `QSplitter.setSizes()` no sirve
para arreglar esto en el constructor (no hay geometria real todavia
durante `__init__`, se ignora silenciosamente - confirmado midiendo
offscreen). Se soluciono con `table.setMinimumWidth(650)`, que si se
respeta sin importar cuando se aplique.

Probado: 3 tests de CRLF Injection y 3 de LDAP Injection (cada uno
contra un servidor de laboratorio vulnerable + su contraparte
protegida), mas una re-corrida de `tools/audit_button_stretch.py` en
los 15 paneles/dialogos (sigue en 0 anomalias).

### Resultado

596 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: Host Header Injection

Otra clase real y usada a diario en bug bounty: muchas aplicaciones
detras de un proxy confian en el encabezado `Host` (o
`X-Forwarded-Host`) para construir URLs absolutas (enlaces de reseteo
de contrasena, canonical URLs, redirects) en vez de usar una
configuracion fija del servidor - permite envenenar el enlace de
reseteo de contrasena que recibe otro usuario, o contaminar una cache
intermedia.

`run_host_header_injection_checks` envia el `Host`/`X-Forwarded-Host`
con un marcador bajo el TLD reservado `.invalid` (mismo criterio que
Open Redirect: nunca apunta a un tercero real) y confirma si aparece
reflejado en el encabezado `Location` o en el cuerpo de la respuesta -
`high_confidence`. No itera sobre puntos de inyeccion (muta
encabezados, no parametros), mismo patron que Mass Assignment/
Prototype Pollution: va al principio del orden de reglas del motor.

Verificado ANTES de implementar que httpx respeta un header `Host`
explicito pasado por el llamador (no lo sobreescribe con el host real
de la URL) - confirmado con un servidor minimo que hace eco del Host
recibido, antes de construir toda la regla sobre ese supuesto.

Probado con un servidor de laboratorio que arma un enlace de reseteo
de contrasena con el Host recibido (vulnerable) y su contraparte con
dominio fijo (segura): 3 tests, detecta en el vulnerable, no en el
seguro, se puede desactivar.

### Resultado

599 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: archivos sensibles expuestos (.git, .env, backups, claves)

Clase extremadamente comun y de alto impacto en bug bounty que no
estaba cubierta: probar un conjunto fijo de rutas conocidas (`.git/
HEAD`, `.git/config`, `.env`, `wp-config.php.bak`, `.svn/entries`,
`docker-compose.yml`, `web.config`, `backup.sql`, `.aws/credentials`,
`id_rsa`) en la raiz del host.

`core/exposure/sensitive_files.py` compara CADA candidato contra una
ruta de CONTROL generada al azar que nunca existe de verdad - si el
candidato devuelve exactamente lo mismo (status + bytes) que el
control, se descarta. Sin este chequeo, cualquier SPA con fallback a
`index.html` para rutas desconocidas generaria 10 falsos positivos de
una sola vez; ademas se exige una huella de contenido especifica por
archivo (ej. `"[core]"` para `.git/config`, `"PRIVATE KEY"` para
`id_rsa`) antes de reportar, para no confiar solo en el codigo 200.

Boton nuevo "Buscar archivos sensibles" en el panel Recon (URL base
propia, con esquema completo); persiste cada hallazgo con
`record_standalone_finding` (mismo mecanismo que TLS/Subdomain
Takeover).

Probado con `httpx.MockTransport`: deteccion real de `.git/config`,
`.env` e `id_rsa` con sus huellas correctas; sin falso positivo cuando
el archivo no existe (404), cuando un WAF devuelve 200 con una pagina
generica sin la huella esperada, y el caso critico de una SPA que
responde 200 con el MISMO contenido para cualquier ruta (incluida la
de control) - cero hallazgos en los tres casos.

### Resultado

607 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: rate limiting / anti-fuerza-bruta

Clase real y de uso diario: dispara la misma solicitud N veces
SEGUIDAS (secuencial, a diferencia de `core.scanner.race_condition`
que es en paralelo) contra un endpoint sensible (login, OTP, reseteo
de contrasena) y observa si el servidor empieza a rechazar los
intentos (codigo 429, mensaje de "demasiados intentos"/CAPTCHA/
bloqueo).

`core/scanner/rate_limit.py` (`probe_rate_limiting`) es una
heuristica, no una prueba exhaustiva: algunos sistemas bloquean
silenciosamente del lado del servidor sin cambiar la respuesta HTTP,
o limitan con una ventana mas larga que la probada. El hallazgo
(ausencia de limitacion visible) siempre queda en confianza
`potential`. `project_manager.run_rate_limit_probe` sigue el mismo
patron de seguridad que `run_race_condition_probe`: exige
`confirm_mutating=True` explicito para metodos no idempotentes
(repetir un login real puede disparar un bloqueo de cuenta real, que
es justamente lo que se prueba, pero debe ser una decision consciente
del analista). Dialogo + boton "Probar rate limiting" en HTTP History,
mismo lugar que "Probar condicion de carrera".

Probado con 2 servidores de laboratorio REALES: uno que bloquea de
verdad despues de 5 intentos (codigo 429 real) y uno que nunca limita
(siempre 401) - deteccion confirmada en ambos sentidos, no solo
heuristicas sobre datos mockeados.

### Resultado

615 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: Cache Poisoning / Web Cache Deception

Clase de alto impacto (investigacion de James Kettle/PortSwigger):
afecta a TODOS los usuarios que reciben la version envenenada/
cacheada despues, no solo a quien ataca - por eso se trata con
severidad `critical`/`high` aunque la confianza sea `potential`.

- **Envenenamiento via encabezado no incluido en la clave de cache**:
  envia `X-Forwarded-Host` con un marcador y confirma DOS condiciones
  a la vez (no alcanza con una sola): que el valor se refleje en el
  contenido Y que la respuesta tenga encabezados de cacheable
  (`Cache-Control: public/max-age`, o senales de CDN como `X-Cache`/
  `CF-Cache-Status`).
- **Web Cache Deception**: agrega una extension de archivo estatico
  falsa (`.css`) al final de una ruta dinamica y confirma que el
  servidor NO devuelve 404 (sigue sirviendo el contenido original) Y
  que la respuesta es cacheable - la combinacion es lo que permite que
  un CDN cachee contenido sensible pensando que es un recurso
  estatico.

No itera sobre puntos de inyeccion (muta un encabezado o la ruta
completa), mismo patron que Host Header Injection/Mass Assignment: va
al principio del orden de reglas, antes de que las reglas basadas en
puntos consuman el presupuesto.

Probado contra un servidor de laboratorio con ambas tecnicas
vulnerables y sus contrapartes seguras (header ignorado + no
cacheable, extension falsa -> 404): detecta en el vulnerable, no en el
seguro, se puede desactivar.

### Resultado

620 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: deteccion pasiva de objetos serializados (Java/PHP)

Clase que los pentesters buscan a mano todo el tiempo (gadget chains
de Commons Collections/Spring con ysoserial) y que no estaba cubierta:
marcadores de objetos serializados viajando en cookies, la URL o el
cuerpo de la respuesta.

`core/scanner/deserialization_analysis.py` busca la firma base64
EXACTA de `java.io.ObjectOutputStream` (siempre `rO0AB...`, de la
cabecera `0xACED0005`) y el formato nativo de `serialize()` de PHP
(`O:<len>:"<Clase>":<n>:{` / `a:<len>:{`). Regla PASIVA: no envia
ninguna solicitud nueva, y NUNCA intenta explotarlo (fabricar un
gadget chain real requeriria conocer el classpath exacto del
objetivo) - solo senala donde un analista deberia mirar con una
herramienta dedicada.

Probado con un objeto Java serializado REAL construido byte a byte
(cabecera STREAM_MAGIC+STREAM_VERSION+TC_STRING, no un string
inventado que solo imita el prefijo) para confirmar la firma exacta, y
con PHP serializado real en URL/cuerpo. Sin falso positivo con base64
ordinario que no tiene la firma (evita marcar JWTs/tokens comunes).

### Resultado

627 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: Collaborator local (OOB) y ViewState de ASP.NET sin MAC

### Collaborator local

Burp tiene un Collaborator publico con dominio propio en internet,
que confirma interacciones fuera de banda (SSRF ciego, XXE ciego,
inyeccion de comandos que solo dispara un `nslookup`/`curl`) sin
depender de que la respuesta HTTP original muestre algo. VulnForgeTH
no tiene infraestructura publica propia (dominio, VPS) - se le
pregunto explicitamente al usuario si contaba con algo de eso antes
de construir nada, y eligio la opcion local-only.

`core/collaborator/server.py` implementa un servidor DNS+HTTP real
que corre en la propia maquina: `LocalCollaboratorServer` levanta un
`ThreadingHTTPServer` (puerto efimero, `0.0.0.0`) y un servidor UDP
que parsea mensajes DNS en formato wire real con `dnspython`
(`dns.message`, sin simular el protocolo). `new_payload()` genera un
identificador unico; cada hit HTTP a `/<id>` o consulta DNS a
`<id>.collab.local` se registra como `Interaction` (tipo, payload,
detalle, IP de origen) y queda disponible via `list_interactions()`.
Intenta abrir el puerto DNS estandar (53) y cae a uno alternativo si
no tiene permisos, dejando el motivo en `dns_error`.

Honestidad de alcance: esto SOLO detecta una interaccion si el
objetivo puede alcanzar esta maquina (laboratorio local, VPN
compartida, red donde controlas el DNS) - no es equivalente al
Collaborator publico de Burp, y el dialogo (`CollaboratorDialog`, en
Reconocimiento) lo dice explicitamente en su texto de introduccion.
La UI muestra el payload HTTP y, si el puerto DNS esta activo, el
hostname sugerido, con una tabla que se refresca cada 800ms con las
interacciones recibidas.

Bug encontrado probando contra un cliente real (no una suposicion):
`start_dns(port=0)` dejaba `self.dns_port` con el valor pedido (`0`)
en vez del puerto real asignado por el sistema operativo, causando
`ConnectionResetError [WinError 10054]` al intentar usarlo. Se corrigio
leyendo el puerto real con `sock.getsockname()[1]` despues del bind.

### ViewState de ASP.NET sin proteccion MAC

`core/scanner/viewstate_analysis.py` agrega una regla PASIVA (no
envia solicitudes nuevas) que detecta paginas ASP.NET Webforms donde
el campo oculto `__VIEWSTATE` esta presente pero `__VIEWSTATEMAC` no
lo esta - una configuracion (`EnableViewStateMac="false"` o
equivalente) que permite modificar el ViewState serializado sin que
el servidor lo detecte, abriendo la puerta a deserializacion
insegura/RCE si se combina con gadgets conocidos de .NET. Reutiliza
el parser HTML existente (`core.crawler.html_parser.parse_html`),
evalua cada formulario de la pagina de forma independiente, y es
case-insensitive en los nombres de campo. Severidad CRITICAL,
confianza CONFIRMED (es un hecho verificable, no una heuristica).

### Resultado

638 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado).

## Post-roadmap: CORS mal configurado y pantalla de Monitoreo continuo

### CORS mal configurado (Access-Control-Allow-Origin inseguro)

Clase buscada constantemente en bug bounty real por lo facil que es de
explotar: `core/scanner/active/rules.py` agrega
`run_cors_misconfiguration_checks`, que envia dos solicitudes con
`Origin` controlado por el escaner (un dominio arbitrario invalido, y
`null`) y confirma la condicion REALMENTE explotable, no solo "hay
encabezados CORS":

- **Reflejo exacto del Origin enviado** en `Access-Control-Allow-Origin`
  (`allow_origin == origin`, nunca solo "esta presente") - si ademas
  viene `Access-Control-Allow-Credentials: true`, es CRITICAL/CONFIRMED:
  cualquier sitio puede hacer que el navegador de la victima envie una
  solicitud autenticada y leer la respuesta.
- **`Access-Control-Allow-Origin: *` junto con credenciales habilitadas**:
  HIGH/CONFIRMED, no CRITICAL - los navegadores modernos exigen que el
  servidor refleje el origen EXACTO para exponer una respuesta con
  credenciales; un `*` literal sigue siendo una mala configuracion real,
  pero no es directamente explotable via `fetch(..., {credentials:
  'include'})` como el reflejo exacto.

No itera sobre puntos de inyeccion (muta el encabezado `Origin`), mismo
patron que Host Header Injection/Cache Poisoning. Probado contra un
servidor de laboratorio con tres variantes: refleja cualquier origen
con credenciales (vulnerable), `*` con credenciales (vulnerable,
severidad distinta), y lista blanca real que solo acepta un origen fijo
(segura) - sin falso positivo en la segura ni en un endpoint sin
encabezados CORS.

### Pantalla de Monitoreo continuo

El monitoreo continuo (`vulnforge monitor`, comparacion contra una
base guardada, aviso por webhook) ya existia por linea de comandos
desde un post-roadmap anterior, pero armar la tarea programada de
Windows requeria usar `schtasks` a mano en una terminal. Ahora hay una
pantalla dedicada (`MonitoringDialog`, accesible desde Proyectos ->
"Monitoreo continuo...") que hace exactamente lo mismo sin salir de la
app:

`core/monitoring/scheduler.py` separa la parte testeable sin Windows
(armar el comando `vulnforge monitor` y escribir el script .bat que la
tarea va a ejecutar) de la parte que si depende de `schtasks.exe`
(crear/eliminar/consultar/disparar la tarea) - esta ultima devuelve un
error explicito en cualquier sistema que no sea Windows, en vez de
fingir que funciono. El dialogo permite elegir pasivo/activo,
frecuencia (diaria/semanal/por hora), hora de inicio y webhook
opcional (generic/Slack/Discord), y muestra el estado real de la tarea
(`schtasks /Query`) con un boton para dispararla manualmente.

Bug encontrado por el mismo script de auditoria de botones estirados
que corrigio el Proxy al principio de este proyecto: la fila de
botones del dialogo no tenia `addStretch(1)`, asi que los 4 botones se
estiraban para llenar todo el ancho - mismo patron de siempre,
corregido igual.

### Resultado

648 tests en verde (1 deseleccionado: fallo preexistente de Playwright
no relacionado; 1 test adicional omitido a proposito porque solo
aplica fuera de Windows, donde este sistema no esta corriendo).

## Post-roadmap: listado de directorios expuesto y metodo TRACE habilitado

Dos clases clasicas de "information disclosure"/configuracion
descuidada que seguian faltando tras el barrido de CORS.

### Listado de directorios expuesto (autoindex)

`core/scanner/passive/rules.py` agrega `check_directory_listing_exposed`:
regla PASIVA (no envia ninguna solicitud nueva) que exige DOS
marcadores a la vez en el cuerpo de la respuesta HTML - nunca uno
solo - para no confundir una pagina que legitimamente se llame
"Index of articles" con un autoindex real:

- Apache/nginx: `<title>Index of` + `Parent Directory`.
- `http.server`/wsgiref de Python: `Directory listing for /` + `<hr>`.

Probado con ambos formatos reales (vulnerable) y con una pagina cuyo
titulo coincidentemente contiene "Index of" pero no trae el segundo
marcador (segura, sin falso positivo).

### Metodo HTTP TRACE habilitado (Cross-Site Tracing)

`core/scanner/active/rules.py` agrega `run_trace_method_checks`:
envia una sola solicitud TRACE con un encabezado marcador propio y
confirma que el servidor devuelve 200 haciendo eco de ese encabezado
en el cuerpo - el comportamiento caracteristico de TRACE que permite
Cross-Site Tracing (leer encabezados que JavaScript no deberia poder
leer directamente, combinado con un XSS en el mismo dominio). Una
sola solicitud, no itera sobre puntos de inyeccion, mismo patron que
Host Header Injection/CORS.

Probado contra un servidor de laboratorio que hace eco real de la
solicitud TRACE (vulnerable, como lo hacen Apache/IIS por defecto en
versiones viejas) y uno que responde 405 a TRACE (segura, sin falso
positivo).

### Resultado

655 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: HTTP Verb Tampering (bypass de autorizacion)

Clase documentada en OWASP WSTG-ATHZ-03: algunos middlewares de
autenticacion solo revisan el metodo HTTP "oficial" (tipicamente
GET/POST) y no contemplan que ciertos frameworks/proxies permiten
sobreescribir el metodo efectivo despues de que el control de acceso
ya decidio, o tratan HEAD de forma distinta a GET.

`core/scanner/active/rules.py` agrega `run_http_verb_tampering_checks`,
que SOLO corre cuando la solicitud base ya esta bloqueada (401/403) -
si no hay nada bloqueado, no hay nada que "bypasear". Prueba dos
variantes independientes:

- **Sobreescritura de metodo**: POST con `X-HTTP-Method-Override`
  (o `X-HTTP-Method`/`X-Method-Override`) seteado al metodo original.
  Si devuelve 200 donde la solicitud original devolvia 401/403, es
  HIGH/CONFIRMED.
- **HEAD sin el mismo control**: si HEAD devuelve 200 donde GET/POST
  devuelven 401/403, el atacante puede confirmar que un recurso
  protegido existe (o filtrar datos via encabezados de la respuesta).

Probado contra tres servidores de laboratorio: uno vulnerable a la
sobreescritura de metodo, uno vulnerable solo via HEAD, y uno que
aplica el mismo control 403 a todos los metodos (seguro, sin falso
positivo). Tambien se verifica que la regla no corre en absoluto
cuando la solicitud base no estaba bloqueada.

### Resultado

660 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: XPath Injection y Session Fixation (ultimos dos gaps vs. Burp)

Con estas dos clases, la lista de tipos de vulnerabilidad que cubre
VulnForgeTH queda al nivel de los checks de Burp Suite Pro; lo que
sigue de aca en mas es pulir precision (falsos positivos) y UX, no
agregar clases nuevas.

### XPath Injection

`core/scanner/active/rules.py` agrega `run_xpath_injection_checks`:
booleana, con la MISMA logica AND-based que SQLi/NoSQLi (`' or
'1'='1` deberia parecerse al baseline, `' or '1'='2` deberia diferir)
- a diferencia de LDAP Injection, que es OR-based y usa la logica
inversa, porque el payload de XPath amplia la condicion sobre el
MISMO nodo en vez de agregar coincidencias nuevas a un filtro.

Probado contra un servidor de laboratorio que simula `//user[username=
'<valor>']` concatenado sin escapar (vulnerable) y su contraparte
parametrizada/literal (segura, sin falso positivo).

### Session Fixation

A diferencia de todas las reglas anteriores (que evaluan una sola
solicitud/respuesta), Session Fixation necesita comparar el
identificador de sesion ANTES y DESPUES de autenticarse - no entra en
el modelo de "regla activa sobre una transaccion". Por eso se
implemento como una prueba manual (`core/scanner/session_fixation.py`
+ `SessionFixationDialog`, igual patron que Race Condition/Rate
Limiting): el analista selecciona en Historial la transaccion de
login y la prueba reenvia esa solicitud EXACTA (reutilizando la
Cookie que el cliente ya tenia) y compara:

- Si la respuesta no emite un Set-Cookie nuevo para el nombre de
  cookie que parece ser la sesion (sessionid/session/phpsessid/
  jsessionid/sid/connect.sid/...), o lo reemite con el MISMO valor,
  es HIGH/POTENTIAL: el servidor no esta rotando el identificador de
  sesion al autenticar.
- Si emite un valor distinto, no hay hallazgo.

Mismo gate que Race Condition/Rate Limiting: reenviar un login real
(POST) exige `confirm_mutating=True` explicito, porque puede crear un
segundo login real. Probado contra un servidor de laboratorio que NO
rota la sesion (vulnerable), uno que SI la rota (seguro), el caso sin
ninguna cookie de sesion reconocible, y persistencia del hallazgo sin
que otro motor lo borre.

Bug encontrado por el audit de botones estirados (el mismo script de
siempre): "Correr prueba" en `SessionFixationDialog` estaba agregado
directo a un QVBoxLayout sin su propia fila - mismo patron que el bug
de Proyectos al principio del proyecto, corregido igual.

### Resultado

671 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: auditoria sistematica de compresion vertical (pulido, no clases nuevas)

Con todas las clases de vulnerabilidad al nivel de Burp Pro (seccion
anterior), el foco pasa de "agregar clases" a "pulir precision/UX" -
el mismo pivote que se recomendo explicitamente. Primer resultado:
`tools/audit_vertical_squeeze.py`, un script de diagnostico nuevo
(hermano de `audit_button_stretch.py`) que instancia cada panel a una
altura de notebook realista (1600x768, mas chica que los 2560x1440 de
pantalla completa del otro audit) y busca el mismo bug que ya afecto
al Proxy y a Vulnerabilidades: muchas tarjetas apiladas en un
QVBoxLayout sin QScrollArea, que Qt termina comprimiendo todas en vez
de dejar scroll. Distingue explicitamente los widgets que manejan su
propio scroll interno (tabla, QPlainTextEdit, lista - que encogerse
ahi es normal, aparece una scrollbar propia) de los contenedores
(tarjetas, splitters) que si se rompen visualmente al comprimirse sin
scroll.

Encontro el bug real en 3 paneles (no en los 13): **Intruder**,
**Recon (TLS/JS/DNS)** y **Autenticacion** - los tres con varias
tarjetas apiladas y ninguno con `QScrollArea`. Corregidos con el mismo
patron ya usado en Proxy/Vulnerabilidades (envolver el contenido en un
`QScrollArea`, dejando que cada tarjeta ocupe su tamano natural y el
usuario baje para ver el resto). Confirmado offscreen: 0 widgets
comprimidos en los 13 paneles a 1600x768, y el audit de botones
estirados sigue en 0 sobre los 18 paneles/dialogos.

### Resultado

671 tests en verde (sin tests nuevos - fix de layout puro, verificado
con los dos scripts de auditoria offscreen).

## Post-roadmap: SQL Injection time-based (ciega), cerrando una brecha de profundidad real

Segundo resultado del pivote a "profundidad, no clases nuevas": un
analisis del codigo encontro que `run_sqli_checks` solo tenia
error-based y boolean-based, pero NO time-based - la unica tecnica que
confirma inyeccion cuando el endpoint devuelve la respuesta IDENTICA
sin importar si la condicion es verdadera o falsa (boolean-based ciega
no tiene nada diferenciable que medir ahi) y no hay errores SQL
visibles (error-based suprimido). El patron ya existia en el proyecto
para Command Injection (`_COMMAND_INJECTION_SLEEP_SECONDS`,
`_TIMING_SLACK_SECONDS`), solo que nunca se habia reutilizado para
SQLi.

`run_sqli_checks` ahora prueba, cuando boolean-based no encontro nada:
un payload de retraso por motor de base de datos (`SLEEP({s})` MySQL,
`WAITFOR DELAY` SQL Server, `pg_sleep({s})` PostgreSQL), mas una
solicitud de CONTROL con el valor original (sin payload) enviada en el
mismo momento para medir la latencia real de red en vez de depender de
un baseline viejo - exactamente el mismo patron de Command Injection.
Severidad HIGH, confianza HIGH_CONFIDENCE (una diferencia de tiempos
de ~5 segundos no es casualidad de red).

Probado contra un servidor de laboratorio que devuelve SIEMPRE el
mismo JSON generico (para confirmar que boolean-based de verdad queda
ciego ahi) pero duerme de verdad cuando reconoce el payload de retraso
- mismo estilo de prueba (sleep real, no simulado) que ya se usaba
para Command Injection.

### Resultado

674 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

**Bug real encontrado corriendo la suite completa (no en una prueba aislada)**:
agregar la rama time-based de SQLi dejo sin presupuesto a LDAP
Injection y SSRF en transacciones de un solo punto de inyeccion
(`max_requests_per_transaction` por defecto, 40, se agotaba antes de
que les tocara el turno - confirmado reproduciendo el caso con
presupuesto ilimitado y buscando el minimo que sigue detectando todo:
45). Subido el valor por defecto a 50 en `ActiveScanConfig`. Reflejo
directo de que el presupuesto fijo por transaccion es un recurso
compartido entre TODAS las reglas activas, y crece la lista de reglas
sin aumentarlo puede apagar reglas tardias en silencio.

## Post-roadmap: Grep Match en Intruder (tercera brecha de profundidad)

Tercer resultado del pivote a profundidad: Intruder solo ofrecia
codigo/tamano/tiempo para encontrar el resultado interesante entre
cientos de intentos (`_highlight_length_anomalies`), lo que falla en
el caso mas clasico de fuerza bruta de login: la app devuelve el MISMO
codigo 200 y un tamano de respuesta casi identico (contenido dinamico,
timestamps, tokens) tanto para credenciales validas como invalidas -
ahi la unica senal real es una palabra en el cuerpo ("Bienvenido" vs
"Credenciales invalidas"), que no habia forma de marcar.

`IntruderConfig.grep_match_terms` (tupla de terminos, separados por
';' en la UI) + `IntruderResult.grep_matched`: coincide si CUALQUIERA
de los terminos aparece en el cuerpo COMPLETO de la respuesta -nunca
solo en `response_body_preview`, que esta truncado a
`max_captured_body_bytes` (5000 por defecto) y podria no contener el
termino si aparece mas adelante-. Nueva columna "Coincide" en la tabla
de resultados (resaltada en rojo/negrita), y un campo "Grep Match"
junto a la configuracion del ataque.

Probado contra un servidor de laboratorio que simula exactamente ese
escenario: mismo codigo 200 y tamano casi identico para 4 intentos de
password, con un comentario HTML de fecha fija que hace que solo el
texto final difiera - confirma que `grep_matched` es `True` unicamente
para la contrasena correcta, y que sin terminos configurados queda en
`False` (no se activa solo).

### Resultado

676 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: resiliencia del escaneo por lotes (cuarta brecha de profundidad)

Cuarto resultado del pivote a profundidad: `scan_history_passively` y
`scan_history_actively` recorrian TODO el historial llamando a
`scan_transaction_passively`/`scan_transaction_actively` por cada
transaccion, sin envolver esa llamada en un `try/except`. Una
excepcion inesperada en UNA transaccion (datos corruptos, una
respuesta con una forma rara que rompe un parser) tumbaba el bucle
COMPLETO - todas las transacciones que venian despues en el historial
nunca se llegaban a escanear, en silencio (el usuario solo veia el
mensaje de error generico de la UI, sin saber que gran parte del
historial habia quedado sin analizar). En un escaneo real sobre
cientos de transacciones capturadas durante horas de Proxy/Crawler,
esto podia costar carisimo.

Ambas funciones ahora devuelven `(total, errors)` en vez de solo
`total` - mismo criterio que ya usaba `scan_history_for_cve_correlation`
("nunca se tumba el analisis completo por un fallo puntual, solo se
omite y se sigue"). Actualizados los 4 lugares que las llamaban (CLI,
Vulnerabilidades, Crawler): cada uno ahora reporta cuantas
transacciones fallaron (avisos en stderr en CLI, un QMessageBox con el
detalle en la UI) sin perder los resultados de las que si funcionaron.

Probado inyectando una excepcion deliberada en la transaccion del
medio de un lote de 3 (via monkeypatch, sin tocar red real) y
confirmando que las otras 2 SI quedan escaneadas y persistidas, y que
el error de la rota aparece en la lista devuelta.

### Resultado

678 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: deteccion de sesion expirada durante un escaneo activo largo (quinta brecha)

Quinto resultado del pivote a profundidad: `check_session_still_valid`
(`core/auth/session_check.py`) ya existia, pero era 100% manual - una
sola solicitud disparada desde un boton en el panel Autenticacion. Un
escaneo activo real sobre cientos de transacciones puede tardar
minutos; si el token/cookie de sesion expira a mitad de camino, todo
lo que sigue se prueba a ciegas contra una app deslogueada (puro
ruido, o peor, falsos negativos silenciosos que el analista descubre
recien al revisar los resultados).

`scan_history_actively` ahora acepta `session_check_url` +
`session_check_headers` + `session_check_every` (20 por defecto):
reverifica la sesion periodicamente reutilizando
`check_session_still_valid`, y si detecta que parece expirada (401/403),
corta el lote ahi mismo y lo reporta en la lista `errors` que la
funcion ya devuelve desde el fix de resiliencia anterior - encaja
directo con ese patron, no hace falta un mecanismo nuevo.

Wireado en dos lugares:

- **Vulnerabilidades**: fila nueva "Reverificar sesion durante el
  escaneo activo (opcional)" con un combo de perfiles de autenticacion
  ya guardados + una URL de prueba.
- **CLI** (`scan` y `monitor`): `--session-check-url` +
  `--session-check-profile` (nombre de un perfil ya guardado en el
  proyecto) - particularmente relevante para `monitor`, que corre sin
  supervision en una tarea programada.

Probado contra un servidor de laboratorio que responde 200 a la
verificacion de sesion las primeras veces y cambia a 401 despues de N
llamadas (simulando una expiracion real a mitad de un lote de 6
transacciones): confirma que el escaneo se corta exactamente ahi, que
sin configurar la reverificacion el lote corre completo igual que
antes, y que si la sesion nunca expira el escaneo tambien termina
normalmente.

### Resultado

681 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: deteccion de batching en GraphQL (sexta brecha de profundidad)

Sexto resultado del pivote a profundidad: `core/api/graphql_analyzer.py`
solo detectaba el endpoint e introspeccion - nada sobre batching de
operaciones (enviar un ARRAY de queries en una sola solicitud HTTP en
vez de un unico objeto JSON). Es la tecnica estandar para bypassear
rate limiting/fuerza bruta en mutaciones sensibles (login, OTP, reseteo
de contrasena) expuestas por GraphQL: si el servidor procesa el array
sin limite, un atacante prueba cientos de combinaciones dentro de UNA
sola solicitud HTTP, evadiendo cualquier control por-solicitud o por-IP.

`probe_graphql_endpoint` ahora tambien envia un array de 3 copias de la
consulta de deteccion y confirma si el servidor responde con un array
de 3 respuestas (batching aceptado) - solo si el endpoint ya se
confirmo como GraphQL, para no gastar una solicitud extra en vano.
Nuevo campo `batching_enabled` en `GraphQLProbeResult`, nuevo hallazgo
`graphql-batching-enabled` (MEDIUM/POTENTIAL: confirma que el
MECANISMO existe, no que haya una mutacion sensible detras explotable -
eso requiere revision manual). Nueva fila en el panel API Security.

Probado contra un servidor de laboratorio que acepta el array y
responde con una lista de respuestas (vulnerable) y su contraparte que
rechaza arrays con 400 (segura, sin falso positivo).

### Resultado

683 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: JWT Algorithm Confusion RS256->HS256 (septima brecha de profundidad)

Septimo resultado del pivote a profundidad: `core/scanner/jwt_analysis.py`
(pasiva) solo cubria `alg=none` y secretos HMAC debiles - nada sobre
confusion de algoritmo. Es el gap de mayor severidad real encontrado en
esta ronda: si un servidor firma tokens legitimos con RSA (RS256) pero
su validador tambien acepta HS256 sin fijar explicitamente el
algoritmo esperado, un atacante que conozca la clave PUBLICA (casi
siempre publicada a proposito, via JWKS o documentacion - nunca
secreta) puede firmar un token HS256 usando esa clave publica como si
fuera el secreto HMAC, y el validador lo acepta igual - bypass
completo de autenticacion, sin necesitar jamas la clave privada.

Como requiere la clave publica del servicio y un reenvio real (no
entra en el modelo de "regla pasiva sobre una transaccion"), se
implemento como una prueba manual (`core/scanner/jwt_alg_confusion.py`
+ `JwtAlgConfusionDialog`, mismo patron que Session Fixation/Race
Condition/Rate Limiting): el analista selecciona en Historial una
transaccion con un JWT RS256, pega la clave publica en PEM, y la
prueba reconstruye el mismo header+payload con `alg=HS256`, lo firma
con HMAC-SHA256 usando los BYTES de la clave publica, y reenvia la
solicitud EXACTA con ese token forjado. Si la respuesta es 2xx, marca
`bypass_likely=True` y persiste un hallazgo CRITICAL/POTENTIAL.

Mismo gate que las otras pruebas manuales: reenviar un metodo no
idempotente exige `confirm_mutating=True` explicito. Probado contra un
servidor de laboratorio con un keypair RSA real (generado con
`cryptography`, ya dependencia del proyecto para la CA del Proxy) y un
JWT RS256 firmado de verdad: un validador vulnerable que acepta ambos
algoritmos (confirma el bypass) y uno que fija RS256 como unico
algoritmo permitido (sin falso positivo, rechaza el forjado).

### Resultado

692 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: limite de profundidad de queries GraphQL (octava brecha)

Octavo resultado del pivote a profundidad: companero natural del
batching (ambas son las dos tecnicas estandar de abuso de GraphQL que
REST clasico no tiene). `core/api/graphql_analyzer.py` no probaba
ausencia de limite de profundidad en queries anidadas - OWASP
API8:2023 "Unrestricted Resource Consumption": una query anidada muy
profunda multiplica el trabajo del resolver, potencialmente de forma
exponencial, tumbando el servidor con UNA sola solicitud HTTP bien
formada.

El truco: la query de prueba se construye sobre el META-esquema de
introspeccion (`__Type.fields -> __Field.type -> __Type.fields -> ...`,
una cadena recursiva valida en CUALQUIER servidor GraphQL con
introspeccion habilitada, sin importar el esquema propio de la
aplicacion) - por eso solo se prueba cuando la introspeccion ya se
confirmo habilitada, nunca antes. `_probe_query_depth` envia esa query
con 150 niveles de anidamiento y confirma: si el servidor la resuelve
sin quejarse (`unbounded_query_depth=True`, posible DoS) o si la
rechaza explicitamente por profundidad/complejidad (hay limite, sin
hallazgo). Nuevo hallazgo `graphql-unbounded-query-depth`
(MEDIUM/POTENTIAL) y fila nueva en API Security.

Probado contra un servidor de laboratorio que resuelve la query
profunda sin limite (vulnerable) y uno que la rechaza con un error
mencionando "exceeds maximum operation depth" (seguro, sin falso
positivo).

### Resultado

694 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: gate de licencia Pro (comercializar white-label + monitoreo continuo)

A pedido explicito del usuario: las dos "opciones pro" (white-label de
informes y monitoreo continuo) iban a ser funciones pagas, no
disponibles para cualquiera. Se eligio el mecanismo mas simple de los
propuestos: una clave de licencia offline, sin servidor de activacion
ni conexion a internet.

**`core/licensing/license_key.py`**: una clave (`VFTH-XXXXX-XXXXX-...`,
Base32) codifica a quien se le vendio la licencia y, opcionalmente, una
fecha de vencimiento (`YYYY-MM-DD`; sin fecha, no vence nunca), firmada
con HMAC-SHA256 truncado a 10 bytes (esquema de las versiones 1.0.0 a
1.0.2, REEMPLAZADO en la 1.0.3 por firma Ed25519: ver la seccion "Licencias:
firma con clave publica" al final de este documento). La app solo VERIFICA claves
(`verify_license_key`); generarlas (`generate_license_key`) vive
exclusivamente en `tools/generate_license_key.py` - una herramienta
INTERNA que nunca se empaqueta ni se distribuye (no esta en
`VulnForgeTH.spec`, no va en el zip ni en el instalador). Honestidad
tecnica explicita en el docstring: esto no es proteccion contra un
atacante decidido a crackear el binario (el secreto de firma vive
embebido en el ejecutable, como cualquier esquema de licencia offline
de este tipo) - es una traba simple contra compartir una clave sin
pagarla, que es exactamente lo que el usuario pidio.

**`core/licensing/store.py`**: persiste la clave activada en
`~/.vulnforge/license.key` (fuera de cualquier proyecto, como
`branding.json`). `is_pro_unlocked()` es el unico punto que el resto de
la app necesita consultar.

**UI**: boton nuevo "Pro" en el encabezado de la barra lateral (junto
al "?" de Acerca de) que abre `LicenseDialog` (activar/ver/quitar la
clave). Gateado en los dos puntos de uso:

- **Informes**: "Configurar marca (white-label)..." queda deshabilitado
  (con tooltip explicito) sin licencia, y el click tambien revalida por
  las dudas antes de abrir el dialogo.
- **Proyectos**: "Monitoreo continuo..." mismo criterio.
- **CLI**: `vulnforge monitor` (el comando pensado para tareas
  programadas desatendidas, donde alguien podria saltearse la UI del
  todo) tambien exige licencia activa - devuelve codigo de salida 3 con
  un mensaje claro si no la tiene.

Nada mas de la app cambia de comportamiento sin licencia: el resto de
los escaneres, pruebas manuales y exportaciones siguen funcionando
igual que siempre.

Probado: generacion/verificacion/alteracion/vencimiento de claves (sin
red), persistencia en disco aislada con archivos temporales, el gate
del CLI con y sin licencia activa, y el gating real de los botones de
UI verificado offscreen (habilitado/deshabilitado segun el estado de
la licencia en ambos paneles).

### Resultado

707 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: Crawler con autenticacion (novena brecha de profundidad)

Noveno resultado del pivote a profundidad: `CrawlConfig` no tenia
ningun campo de encabezados, y ninguna de las dos unicas solicitudes
del motor (`_fetch_one`, `_discover_from_robots`) enviaba nada mas que
la URL - el Crawler solo podia mapear la superficie PUBLICA de un
sitio. En cualquier app real con login (la gran mayoria del area de
ataque interesante: paneles de usuario, APIs internas, funcionalidad
de admin) quedaba completamente ciego.

`CrawlConfig.headers` (reutilizando los mismos encabezados de un
`AuthProfile` ya guardado en Autenticacion/Vulnerabilidades - mismo
patron de reutilizacion ya establecido) ahora se envia en cada
solicitud del motor normal Y del motor con Playwright
(`new_context(extra_http_headers=...)`). Combo nuevo "Autenticacion"
en el panel Crawler, junto al resto de los limites del rastreo.

Probado contra un servidor de laboratorio con un area protegida detras
de un encabezado `Authorization`: con el encabezado correcto, el
crawler llega a `/panel` y descubre `/panel/secreto` enlazado desde
ahi; sin el, `/panel` devuelve 403 y `/panel/secreto` nunca se
descubre (sin regresion en el caso sin autenticacion, que sigue siendo
la mayoria de los rastreos).

### Resultado

709 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: soft-block por latencia en rate limiting (decima brecha)

Decimo resultado del pivote a profundidad: el propio docstring de
`core/scanner/rate_limit.py` ya documentaba la limitacion conocida -
"bloquean silenciosamente del lado del servidor sin cambiar la
respuesta HTTP (soft-block invisible)". El motor ya media
`duration_ms` por cada intento, pero esa medicion nunca se usaba para
nada mas que mostrarla: `looked_throttled` solo miraba codigo 429 o
frases explicitas. Un soft-block real (el servidor sigue devolviendo
200/401 pero cada intento tarda progresivamente mas, para desalentar
fuerza bruta sin romper la UX ni revelarle al atacante que fue
detectado) pasaba completamente desapercibido.

`_detect_latency_trend` compara el promedio de duracion del primer
tercio de intentos EXITOSOS contra el ultimo tercio, exigiendo DOS
umbrales a la vez (factor >=2x Y un minimo de 200ms de diferencia
absoluta) para no confundirlo con variabilidad normal de red - mismo
criterio de doble umbral ya usado en otras reglas del proyecto para
evitar ruido. Nuevo campo `soft_block_suspected` en
`BruteForceProbeResult`.

Importante: cuando se sospecha soft-block, el hallazgo que se persiste
es DISTINTO (`rate-limit-soft-block-suspected`, LOW/POTENTIAL) al de
"ausencia de rate limiting" (`missing-rate-limiting`, MEDIUM) y
mutuamente excluyente - un soft-block sugiere que el servidor SI tiene
alguna proteccion (disfrazada), lo opuesto a afirmar que no hay
ninguna.

Probado contra un servidor de laboratorio que tarda cada vez mas por
intento sin devolver ninguna senal explicita (detecta la tendencia),
uno de latencia constante (sin falso positivo), y confirmando que con
muy pocos intentos no se afirma nada (sin suficiente granularidad).

### Resultado

713 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: HTTP Request Smuggling TE.TE (onceava brecha de profundidad)

Onceavo resultado del pivote a profundidad: `core/scanner/smuggling.py`
solo probaba CL.TE y TE.CL - las dos tecnicas "clasicas" de la
metodologia de PortSwigger. TE.TE (desync por ofuscacion del
encabezado Transfer-Encoding) es la variante mas moderna: ambos
extremos dicen soportar `chunked`, pero uno de los dos es enganado
para NO tratarlo como tal mediante un segundo encabezado
Transfer-Encoding ofuscado (valor invalido, TAB en vez de espacio,
espacio antes de los dos puntos). Relevante en la practica porque
muchos WAF/proxies ya filtran CL.TE/TE.CL obvios pero no estas
variantes ofuscadas - es la tecnica que sigue colandose en
arquitecturas "ya parcheadas".

`detect_request_smuggling` ahora prueba 3 variantes de ofuscacion de
TE.TE ademas de CL.TE/TE.CL, cortando en la primera que confirme (no
hace falta probar las 3). Mismo patron de deteccion por temporizacion
que las otras dos tecnicas: nunca envia un payload de contrabando real,
solo abre su propia conexion y mide si se queda esperando bytes que
nunca llegan.

Probado contra un servidor TCP de laboratorio que se cuelga
especificamente ante un encabezado Transfer-Encoding duplicado/
ofuscado (y NUNCA ante CL.TE/TE.CL normales, que traen un unico
encabezado bien formado) - aislando la deteccion de TE.TE de las otras
dos tecnicas, ya cubiertas en pruebas existentes.

### Resultado

716 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: Evidence Integrity Engine (primer pilar de la propuesta "VulnForge Intelligence")

A pedido explicito del usuario, tras una propuesta externa de 8
mejoras estrategicas (Attack Path Intelligence, Business Logic
Analyzer, Evidence Integrity, Reduccion inteligente de falsos
positivos, API Intelligence, Client-Side Intelligence, Security
Regression Intelligence, Extension SDK), se eligio empezar por la mas
acotada y de mayor retorno inmediato: un paquete de evidencia
exportable y VERIFICABLE criptograficamente.

**`core/evidence/signing.py`**: clave RSA 2048 propia de esta
instalacion (generada una sola vez, `~/.vulnforge/evidence_signing_key.pem`,
mismo criterio que la clave de licencia), firma con RSA-PSS/SHA-256.
Honestidad tecnica explicita en el docstring (mismo criterio que
`core.licensing`): esto es integridad verificable (el manifiesto no
cambio un solo byte desde que se firmo), no una identidad respaldada
por una PKI externa - es auto-firmado, igual que el certificado CA que
ya genera el Proxy.

**`core/evidence/manifest.py`**: un hash SHA-256 por cada archivo
(solicitud/respuesta original, capturas de pantalla) mas los metadatos
del hallazgo, serializado de forma CANONICA (claves ordenadas) para
que firmar y re-verificar produzcan exactamente los mismos bytes sin
importar el orden en que Python arme el diccionario.

**`project_manager.export_verifiable_evidence_package`**: arma un
.zip autocontenido con `manifest.json` + `manifest.sig` + la clave
publica (`signer_public_key.pem`, viaja DENTRO del paquete) + la
evidencia de cada hallazgo elegido (todos por defecto, o una lista de
ids).

**`core/evidence/verify_package.py`**: reverifica un paquete recibido
sin necesitar nada mas que el propio .zip - confirma la firma del
manifiesto Y que cada archivo listado tiene EXACTAMENTE el hash que
declara. Distingue 3 casos: autentico, manifiesto alterado (firma
invalida), o archivo de evidencia alterado (firma valida pero hash no
coincide) - para que el analista sepa EXACTAMENTE que se toco.

Wireado en **Informes** (botones "Exportar paquete verificable..." /
"Verificar paquete...") y en el **CLI** (`export-evidence` /
`verify-evidence`, para integrarlo en pipelines de custodia de
evidencia).

Probado: firma/verificacion RSA aislada (clave distinta, dato
alterado, firma basura), manifiesto canonico, y un roundtrip completo
de exportar un proyecto real y confirmarlo autentico - mas DOS pruebas
que alteran deliberadamente el .zip despues de exportado (un byte de
una captura, y un byte del propio manifiesto) confirmando que la
verificacion detecta AMBOS casos distintos.

### Resultado

731 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: Business Logic Analyzer

Al revisar los 8 pilares de la propuesta, se confirmo que 6 de los 7
restantes YA EXISTIAN en el proyecto bajo otro nombre: Attack Path
Intelligence = `core/chains` (ya "Hecho"), API Intelligence =
`core/api` (REST/GraphQL/OpenAPI, ya "Hecho"), Extension SDK =
`core/extensions`, Client-Side Intelligence = `core/jsanalysis`,
Security Regression Intelligence = `core/reports/scan_diff.py` +
`core/retest.py`, Reduccion de falsos positivos = `core/filters.py`
(ya "Hecho"). El UNICO hueco real era Business Logic Analyzer, asi
que se construyo solo eso en vez de duplicar trabajo ya hecho.

**`core/scanner/business_logic.py`**: busca campos de precio/monto
(`price`, `amount`, `total`, `discount`, `precio`, `monto`...) o de
cantidad (`quantity`, `qty`, `cantidad`...) en el cuerpo JSON o
form-urlencoded de una solicitud ya capturada, y reenvia variantes con
esos campos manipulados (precio en 0/negativo/irrisorio, cantidad
negativa/cero) para ver si el servidor las acepta igual (2xx) en vez de
recalcularlas del lado del servidor. Honestidad tecnica explicita en
el docstring (mismo criterio que las otras pruebas activas de este
motor): un 2xx no prueba impacto real por si solo - el total podria
recalcularse en otro paso posterior - confianza POTENTIAL.

Wireado en **Historial** (boton "Probar logica de negocio"), mismo
patron que Race Condition/Session Fixation/JWT Alg Confusion: exige
`confirm_mutating=True` explicito para metodos no idempotentes, y
persiste un hallazgo (`business-logic-parameter-tampering`, severidad
MEDIUM, confianza POTENTIAL) cuando alguna variante manipulada es
aceptada.

Probado contra un servidor de laboratorio real que confia ciegamente
en el cliente (vulnerable) y otro que revalida cada campo (seguro), mas
persistencia end-to-end (exige confirmacion, no pisa hallazgos de
otros motores sobre la misma transaccion).

### Resultado

740 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Client-Side Intelligence

`core/jsanalysis/` solo tenia `js_secrets.py` (busqueda de credenciales
expuestas). A pedido explicito del usuario, se agregaron las otras dos
piezas tipicas de un analisis client-side: deteccion de sinks
peligrosos y de librerias con CVEs conocidos por version.

**`core/jsanalysis/js_sinks.py`**: heuristica (regex) sobre archivos
.js ya capturados para `eval()`, `new Function()`, `document.write()`,
asignaciones a `.innerHTML`/`.outerHTML` (con exclusion explicita de
"vaciar con ''", que no es un sink real) y `dangerouslySetInnerHTML`
de React - mas un listener de `postMessage` sin ninguna referencia a
`event.origin` en las ~400 cadenas siguientes de codigo (el patron de
vuln real, no solo "usa postMessage"). Honestidad explicita en el
docstring: la sola presencia de estos patrones NO prueba una inyeccion
explotable - confianza INFORMATIVE (POTENTIAL solo para postMessage,
que es un patron de vulnerabilidad en si mismo, no solo un sink).

**`core/jsanalysis/js_libraries.py`**: identifica la version de
jQuery/AngularJS/Lodash/Moment.js/Bootstrap/Handlebars por su banner
de cabecera tipico y la compara contra una tabla CURADA (sin red,
offline) de versiones con CVEs publicos conocidos (XSS de jQuery
pre-3.5.0, Prototype Pollution de Lodash pre-4.17.21, ReDoS de
Moment.js pre-2.29.4, etc.) - el equivalente client-side de
`core/cve/correlator.py` (que solo mira banners de SERVIDOR).

Ambos se corren junto a `check_js_secrets` dentro de
`scan_history_for_js_secrets` (mismo motor "js", reemplazo idempotente
por transaccion); las etiquetas de UI en Crawler y Recon se
actualizaron a "Client-Side Intelligence" para reflejar el alcance
ampliado.

### Resultado

757 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Attack Path Intelligence

`core/chains/patterns.py` solo tenia 3 patrones declarativos (XSS +
cookie sin HttpOnly, CORS con credenciales + IDOR, SQLi + traza de
error). A pedido explicito del usuario, se agregaron 4 patrones mas,
todos sobre rule_id REALES que ya producen los motores pasivo/activo
(ver scanner/active/rules.py) - nunca inventados:

- **Mass Assignment + control de acceso roto -> escalada de
  privilegios** (`mass-assignment-reflected` + `id-manipulation-same-
  identity`): poder setear campos no autorizados Y apuntar al registro
  de otro usuario en la misma solicitud.
- **CRLF Injection + cache poisoning -> HTTP Response Splitting
  envenena el cache de TODOS los visitantes** (`crlf-injection` +
  `cache-poisoning-unkeyed-header`/`web-cache-deception`): el mismo
  primitivo que normalmente afecta una sola victima pasa a afectar a
  cualquiera que pida esa URL desde el cache.
- **Host Header Injection + Open Redirect -> envenenamiento de
  restablecimiento de contrasena** (`host-header-injection` +
  `open-redirect`): clase de vulnerabilidad real y bien documentada
  (password reset poisoning).
- **Prototype Pollution + XSS reflejado -> gadget de ejecucion de
  script** (`prototype-pollution-reflected` + `reflected-xss`): la
  Prototype Pollution sola no prueba impacto hasta encontrar un
  gadget que lea la propiedad contaminada; un XSS confirmado en el
  mismo host es indicio fuerte de que existe ese flujo.

Mismo criterio de honestidad que los 3 patrones originales: cada
`impact` deja explicito que es una hipotesis basada en coexistencia en
el mismo host, no una prueba de explotacion end-to-end confirmada.

### Resultado

762 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Security Regression Intelligence

`core/reports/scan_diff.py` solo compara 2 exportaciones puntuales
dadas por el analista; `core/retest.py` reverifica un hallazgo UNA vez
y lo marca RESOLVED. Ninguno de los dos detectaba automaticamente el
caso real de una "regresion": algo que se marco RESUELTO y volvio a
aparecer en un escaneo posterior - quedaba invisible, porque
`_replace_findings_for_transaction` simplemente borra las filas viejas
(con su estado RESOLVED) y crea filas nuevas en estado NEW.

**Nuevo estado `FindingStatus.REGRESSED`** (`core/models.py`): antes
de borrar los hallazgos previos de una transaccion+motor, se guarda
que rule_id estaban en RESOLVED; si alguno de esos mismos rule_id
aparece en el escaneo nuevo, la fila nace en REGRESSED (con una nota
automatica) en vez de NEW - sin perder silenciosamente que esto es una
regresion real, no un hallazgo nuevo cualquiera. Solo RESOLVED
dispara esto (no FALSE_POSITIVE/IGNORED: un falso positivo que
reaparece no es "algo que se corrigio y volvio a romperse").

Wireado en el filtro de estado del panel de **Vulnerabilidades**
("Regresiones (volvio tras marcarse resuelto)"); el filtro "Vigentes"
sigue mostrando las regresiones (son hallazgos activos de nuevo), solo
"Resueltos/Falsos positivos/Ignorados" quedan fuera.

### Resultado

766 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Reduccion de falsos positivos

`core/filters.py` ya filtraba hallazgos "activos" en la UI, y
`core/evidence/dedup.py` ya agrupaba hallazgos repetidos por `rule_id`
para mostrarlos juntos - pero ninguno de los dos ayudaba a DECIDIR
cuales de esos duplicados son ruido. Revisar 50 filas identicas una
por una (la misma regla heuristica disparando en 50 paginas de la
misma app) es el principal motivo de fatiga del analista en un escaner
de este tipo.

**`core/triage/noise_suppression.py`** (nuevo): `detect_templated_noise`
agrupa hallazgos por `rule_id` + evidencia EXACTA, y solo reporta un
grupo cuando se repite al menos `min_occurrences` veces (5 por
defecto). Deliberadamente excluye hallazgos CONFIRMED/HIGH_CONFIDENCE
(un hallazgo ya confirmado no se sugiere como ruido sin importar
cuantas veces se repita) y cualquier hallazgo que el analista ya
reviso (todo estado distinto de NEW) - no sugiere de nuevo algo que ya
se decidio. No borra ni cambia nada por si solo: solo agrupa y deja la
decision al analista.

**`ProjectManager.detect_noise_suspects()`** expone la deteccion sobre
los hallazgos ya guardados (sin escanear de nuevo), y
**`bulk_set_finding_status(finding_ids, status, notes)`** permite
marcar un grupo entero de una sola vez (ej. "falso positivo") en vez
de fila por fila.

Wireado en el panel de **Vulnerabilidades** con la tarjeta "Ruido
repetido": boton "Detectar ruido repetido" que lista los grupos
encontrados, y "Marcar grupo seleccionado como falso positivo" que
pide confirmacion antes de aplicar el cambio en bloque.

### Resultado

781 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de API Intelligence

`core/api/coverage.py` ya comparaba endpoints documentados contra lo
observado en el trafico, y `openapi_importer.py` ya parseaba los
esquemas de seguridad (`securitySchemes`/`securityDefinitions`) por
endpoint - pero ese dato solo se mostraba en una columna de la tabla,
nunca se cruzaba contra nada. El hueco real: un endpoint que la
especificacion marca como protegido podia estar respondiendo 2xx sin
ninguna credencial en el trafico real, y nada lo detectaba.

**`core/api/auth_enforcement.py`** (nuevo):
`check_declared_auth_not_enforced(spec, observed)` recorre los
endpoints que declaran un esquema de seguridad y, usando la misma
tecnica de matching de rutas que `coverage.py`
(`path_template_to_regex`), busca solicitudes observadas que
respondieron 2xx SIN cabecera Authorization/Cookie/API-key visible.
Honestidad explicita en la descripcion del hallazgo: no prueba que
falte autenticacion real (podria haber mTLS, IP allowlisting o un
proxy que inyecta identidad rio arriba sin que quede en las
cabeceras capturadas) - por eso la confianza es HIGH_CONFIDENCE, nunca
CONFIRMED.

**`ProjectManager.check_api_auth_enforcement(spec_id)`**: recorre todo
el HTTP History ya guardado contra una especificacion ya importada
(sin reenviar nada), persiste los hallazgos bajo el motor nuevo
`"api_auth"` (separado de `"api"` para no pisar los hallazgos de
exposicion de JSON sensible sobre la misma transaccion) e idempotente
igual que el resto de los escaneos.

Wireado en el panel de **API Security** con el boton "Verificar
autenticacion declarada", junto al boton de cobertura existente.

### Resultado

794 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Extension SDK

`core/extensions/rule_spec.py` + `core/extensions/engine.py` solo
cubrian 4 `match_type`: falta/presencia de un encabezado de
RESPUESTA, una regex sobre un encabezado de respuesta, y una regex
sobre el cuerpo de respuesta. Una regla personalizada no podia mirar
nada del LADO DE LA SOLICITUD (que header mando el cliente, que decia
el body que se envio), ni el metodo HTTP, ni el codigo de estado
exacto, ni la URL - un hueco real para un SDK de reglas.

**7 `match_type` nuevos**: `request_header_missing`,
`request_header_present`, `request_header_regex`,
`request_body_regex`, `status_code_equals`, `method_equals`,
`url_regex`. Para que el lado de la solicitud sea revisable,
`PassiveExchange` (`core/scanner/finding.py`) gano un campo
`request_body` (antes solo tenia `request_headers`, nunca el cuerpo
de la solicitud); ambos llamadores (`scan_transaction_passively` y
`scan_transaction_custom_rules`) en `project_manager.py` ahora lo
pasan.

Validacion actualizada en `rule_spec.py` (cada `match_type` nuevo
exige su `match_target`/`pattern` igual de estricto que los
originales: `status_code_equals` exige un numero, `method_equals`
exige el nombre del metodo, los `*_regex` exigen una regex valida).
Nada de esto ejecuta codigo del usuario - sigue siendo puro dato, el
mismo contrato de siempre. El combo de tipos en el panel
**Extensiones** se llena de `MATCH_TYPES` automaticamente, sin tocar
la UI.

### Resultado

815 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: code review de los 8 pilares y 3 correcciones

Revision con 8 agentes en paralelo (line-by-line, removed-behavior,
cross-file, reuse, simplificacion, eficiencia, altitud, convenciones)
sobre el diff completo de los 8 pilares. 3 hallazgos eran bugs reales,
confirmados leyendo el codigo y corregidos:

- **REGRESSED volvia a NEW en el segundo re-escaneo**:
  `_replace_findings_for_transaction` (`project_manager.py`) solo
  buscaba hallazgos previos en estado RESOLVED para decidir si la
  reaparicion es una regresion; en la SEGUNDA reaparicion, la fila ya
  estaba en REGRESSED (no RESOLVED), asi que la marca se perdia y
  volvia a nacer como NEW. Fix: el chequeo ahora acepta RESOLVED o
  REGRESSED.
- **Business Logic Analyzer nunca limpiaba un hallazgo corregido**:
  `run_business_logic_probe` solo llamaba a
  `_replace_findings_for_transaction` cuando la corrida encontraba
  problemas; si el servidor se corregia despues, el hallazgo viejo
  quedaba para siempre. Fix: ahora siempre reemplaza (con lista vacia
  si no hay problemas), igual que el resto de los motores.
- **Clave JSON con un punto literal tumbaba la prueba**: en
  `core/scanner/business_logic.py`, una clave como `"shipping.total"`
  colisiona con el separador de nivel que usa `_set_by_path`
  internamente, lanzando un `KeyError` sin capturar. Fix: ese
  candidato se descarta en vez de crashear toda la prueba.

3 tests nuevos que reproducen cada bug antes del fix.

### Resultado

818 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: los 5 hallazgos menores restantes de la revision

- **`core/retest.py`**: la reverificacion pasiva reconstruia
  `PassiveExchange` sin `request_body` (el campo quedaba en blanco),
  pese a que `request_body` ya estaba en el scope de la funcion para
  el motor activo. Trampa latente para el dia que una regla pasiva
  empiece a leer el cuerpo de la solicitud (como ya hace
  `request_body_regex` en reglas personalizadas). Fix: se pasa.
- **`core/api/auth_enforcement.py`**: `urlsplit(req.url)` se
  recalculaba una vez POR CADA endpoint declarado en vez de una vez
  por solicitud. Fix: lo que no depende del endpoint (2xx, sin
  credenciales, path ya parseado) se precalcula una sola vez por
  solicitud antes del loop de endpoints.
- **`core/triage/noise_suppression.py`**: reimplementaba su propio
  criterio de "sin revisar" en vez de reusar `core/filters.py`, y los
  dos se habian desincronizado: un hallazgo REGRESSED (que el filtro
  "Vigentes" ya trata como activo) quedaba afuera de las sugerencias
  de ruido. Fix: nueva constante compartida
  `core.filters.AUTO_ASSIGNED_STATUSES` (los dos estados que el
  sistema asigna solo: NEW y REGRESSED), reusada desde ambos lugares.
- **`core/evidence/manifest.py`**: `build_manifest` re-listaba a mano
  cada campo de `ManifestFindingEntry`/`EvidenceFileEntry` como dict
  literal; agregar un campo nuevo a la dataclass sin acordarse de
  agregarlo aca tambien lo dejaria afuera del manifiesto firmado en
  silencio. Fix: `dataclasses.asdict`.
- **`ui/panels/api_security_panel.py`**: "Verificar autenticacion
  declarada" corria sobre el hilo de la UI (sin QThread), a diferencia
  del resto de los escaneos largos del panel. En un proyecto con mucho
  HTTP History podia congelar la ventana. Fix: nuevo
  `_AuthEnforcementWorker` (mismo patron que `_ApiFindingsScanWorker`).

### Resultado

821 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Evidence Integrity Engine (huella de clave)

El propio docstring de `core/evidence/signing.py` ya era honesto sobre
el limite de la firma auto-firmada: "no hay forma de probar de forma
independiente que la clave privada pertenece a quien dice haberlo
firmado". En la practica, eso significa que cualquiera puede generar
su propia clave y falsificar un paquete que "verifica" perfecto contra
si mismo - el hueco real era no tener ninguna forma de establecer
confianza FUERA de banda para cerrar esa brecha.

**`public_key_fingerprint`** (`core/evidence/signing.py`): SHA-256 de
la clave publica, en hexadecimal separado cada 4 caracteres (mismo
formato que una huella TLS). **`current_installation_fingerprint`**
la calcula para la clave de ESTA instalacion.

**`verify_package`** (`core/evidence/verify_package.py`) ahora acepta
un `expected_signer_fingerprint` opcional: si se da, un paquete
internamente consistente pero firmado por una clave distinta a la
esperada se marca invalido explicitamente (no solo "firma valida",
sino "firma valida PERO de quien no se esperaba"). Sin ese parametro,
el comportamiento es exactamente el de antes (solo consistencia
interna).

Wireado en CLI (`vulnforge show-signing-fingerprint`,
`verify-evidence --expect-fingerprint`) y en el panel **Informes**
(boton "Mi huella de firma..." + un campo opcional al verificar un
paquete). El flujo pensado: el analista comparte su huella de
antemano por un canal ya confiable (en persona, un chat ya
verificado), y quien reciba paquetes despues la usa para confirmar que
vienen de esa instalacion especifica.

### Resultado

832 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Business Logic Analyzer (precision)

La version anterior solo miraba el codigo de estado HTTP, y solo
reconocia campos numericos nativos de JSON. Cuatro mejoras para bajar
falsos positivos y negativos:

- **Linea base**: antes de manipular nada se reenvia la solicitud
  ORIGINAL una vez. Si esa ya no responde 2xx (sesion vencida, token
  de un solo uso consumido, etc.), la prueba queda INCONCLUSA
  (`ran=False`, `baseline_status`) en vez de reportar en falso que "el
  servidor rechazo todas las variantes" - no se puede distinguir una
  validacion de negocio de un fallo general.
- **Rechazo dentro de un 2xx**: muchas APIs contestan siempre 200 y
  ponen el error en el cuerpo (`{"success": false, ...}`, `"errors":
  [...]`, "invalid", "debe ser positivo"). Una respuesta 2xx con esas
  senales, que la linea base NO tenia, cuenta como RECHAZO, no como
  aceptacion (`TamperAttempt.rejected_in_body`). Los marcadores solo
  cuentan si no estaban ya en la linea base, para no confundir texto
  fijo de la pagina con un rechazo real.
- **Montos/cantidades como string**: los cuerpos form-urlencoded (todo
  llega como string) antes no generaban NINGUN candidato, y las APIs
  JSON que mandan montos como string (`"price": "49.99"`, comun para
  no perder precision) tampoco. Ahora `_as_number` reconoce strings
  numericos y la manipulacion respeta el tipo original (manda `"0"` si
  el campo venia como string, `0` si venia como numero) para no
  gatillar un rechazo por formato en vez de por validacion.
- **Cantidad fraccionaria**: ademas de negativa/cero, se prueba `0.5`
  sobre cantidades enteras (comprar "media unidad").

El dialogo de Vulnerabilidades ahora muestra una columna "Resultado"
(ACEPTADO / rechazado / rechazado en el cuerpo) ademas del codigo.

### Resultado

836 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Client-Side Intelligence (flujo DOM XSS)

`js_sinks.py` ya marcaba la PRESENCIA de un sink peligroso (eval,
innerHTML, document.write, ...) en un archivo, pero con confianza
INFORMATIVE y pidiendole al analista que siguiera el flujo de datos a
mano. El paso que faltaba: ver si una FUENTE de taint controlable por
el atacante esta cerca de ese sink, que es exactamente la forma de un
XSS basado en DOM.

**`core/jsanalysis/js_dom_xss.py`** (nuevo):
`check_js_dom_xss_flows` busca, para cada sink de ejecucion/inyeccion
(eval, new Function, document.write, innerHTML/outerHTML,
insertAdjacentHTML, jQuery .html()), una fuente de taint conocida
(`location.hash/search/href`, `document.URL/referrer/cookie`,
`window.name`, `event.data`) dentro de una ventana chica de caracteres
alrededor (un flujo fuente->sink suele vivir en la misma expresion).
Cuando aparecen correlacionados emite un hallazgo POTENTIAL (nunca
CONFIRMED - la cercania en el texto no prueba el flujo, pero es mucha
mas senal que el sink solo), con severidad HIGH para los sinks que
ejecutan/inyectan HTML y MEDIUM para jQuery `.html()`.

Ademas detecta **datos sensibles en web storage**: una clave de nombre
sensible (token, secret, jwt, auth, session, apikey, ...) guardada en
`localStorage`/`sessionStorage`, accesible por cualquier XSS del mismo
origen (a diferencia de una cookie HttpOnly).

Para no sumar una cuarta copia del helper `_looks_like_js` (que ya
estaba repetido en los tres modulos js), se creo
`core/jsanalysis/_common.py` con `looks_like_js`/`content_type_of`,
usado por el modulo nuevo. Wireado en el agregador
`scan_history_for_js_secrets` (motor "js").

### Resultado

848 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Post-roadmap: refuerzo de Attack Path Intelligence (confianza de cadena)

El motor de cadenas marcaba TODA cadena detectada como "critical" por
su impacto, sin distinguir que tan solidos eran los hallazgos que la
forman. Pero el propio docstring del motor ya advierte que una cadena
es una HIPOTESIS, no una prueba: una cadena armada con dos heuristicas
POTENTIAL (ej. prototype-pollution + reflected-xss, ambos indicios) es
mucho menos probable que una de dos hallazgos CONFIRMED - y la salida
no dejaba verlo.

**`AttackChain.confidence`** (`core/chains/engine.py`): cada cadena
toma ahora la confianza de su eslabon MAS DEBIL
(`_weakest_confidence`, orden informative < potential <
high_confidence < confirmed). Una cadena vale tanto como su hallazgo
menos solido: si uno es solo POTENTIAL, toda la cadena es como mucho
POTENTIAL por mas critico que seria el impacto si se confirmara.
Maneja tanto confianzas como enum (`Finding` real) como string
(duck-typing en tests), y cae a POTENTIAL si el objeto no trae el dato.

La vista de cadenas del panel **Vulnerabilidades** ahora ordena por
evidencia primero (lo CONFIRMED arriba) y despues por severidad, y
muestra la etiqueta de confianza en el encabezado de cada cadena -
asi el analista mira primero las cadenas mas probables, no solo las
mas graves en teoria.

### Resultado

852 tests en verde (1 deseleccionado preexistente, 1 omitido fuera de
Windows).

## Refuerzo: correcciones de la 2da revision de codigo

Al revisar los refuerzos nuevos con agentes en paralelo aparecieron
problemas reales de precision en lo recien construido; se corrigieron
todos los confirmados:

**Business Logic** (`core/scanner/business_logic.py`): el interruptor
global `baseline_has_markers` se reemplazo por un diff por-respuesta
(solo cuenta como rechazo un marcador que la linea base NO traia) - antes
un unico marcador en la respuesta original apagaba la deteccion para
todos los intentos y una manipulacion rechazada se reportaba como
aceptada. Ademas `"error": false` / `0` ya no se toma como rechazo (es
convencion de EXITO), y el docstring + el dialogo ahora declaran que la
linea base es una solicitud EXTRA sin modificar.

**Client-Side DOM-XSS** (`core/jsanalysis/js_dom_xss.py`): la correlacion
fuente->sink se acoto a la sentencia del sink (antes una ventana fija de
caracteres cruzaba el `;` y correlacionaba sentencias distintas); se quito
`location` a secas como fuente (falso positivo con el `useLocation()` de
React); y las claves de web storage se marcan por PALABRA
(camelCase/_/-) y no por substring, asi `author`, `sessionCount` y
`tokenizerConfig` dejan de dar falso positivo.

**CI gate** (`cli.py`): nuevo `--min-confidence` (default
`high_confidence`) para que una heuristica POTENTIAL no rompa el build
por si sola.

## Refuerzo: cadenas de ataque cross-subdominio (same-site)

El motor de cadenas solo agrupaba por host EXACTO, asi que un hallazgo en
`assets.x.com` nunca podia encadenarse con uno en `app.x.com` - pero ese
es justamente el camino real de varios ataques entre subdominios. Se
agrego un eje de alcance a los patrones:

**`core/chains/engine.py`**: `ChainPattern` gana `scope` ("host" clasico,
o "site" = mismo dominio registrable/eTLD+1 entre subdominios hermanos) y
`cross_host_only` (exigir >=2 hosts distintos). `_registrable_domain`
calcula el eTLD+1 con una tabla acotada de sufijos de varias etiquetas
(co.uk, com.ar, ...) mas el default de ultimas-dos-etiquetas - heuristica
documentada, no la PSL completa. `find_attack_chains` agrupa ahora en
paralelo por host y por sitio, y elige los matches prefiriendo hosts
distintos cuando el patron es cross-subdominio. `AttackChain` gana
`hosts` (los subdominios involucrados).

**`core/chains/patterns.py`**: dos patrones de sitio nuevos sobre rule_id
reales - `subdomain-takeover-to-session-theft` (takeover + cookie de
sesion debil en un subdominio hermano -> robo/fijacion de sesion si la
cookie esta alcanzada al dominio padre) y `subdomain-takeover-to-cors-exfil`
(takeover + CORS credenciado que refleja el Origin -> exfiltracion
cross-origin). Ambos dejan explicito en su `impact` que el analista debe
confirmar el alcance de la cookie / la confianza del CORS antes de
reportarlo.

**UI** (`graph_layout.py`, `vulnerabilities_panel.py`): una cadena
cross-subdominio muestra el dominio registrable, los subdominios
involucrados y el host de cada eslabon, tanto en el grafo como en la
lista de texto.

### Resultado

Suite completa en verde (sigue 1 deseleccionado preexistente y 1 omitido
fuera de Windows). Fixes de la revision: `test_business_logic.py`,
`test_js_dom_xss.py`, `test_cli.py`. Cadenas cross-subdominio:
`test_attack_chains.py` y `test_chain_graph_layout.py`.

## Giro: harness de validacion (reproducibilidad y falsos positivos)

Una devolucion externa marco -con razon- que el cuello de botella ya no
es agregar mas vulnerabilidades sino DEMOSTRAR que los motores actuales
detectan bien y con pocos falsos positivos. La segunda revision de codigo
lo confirmo: las features recien agregadas tenian bugs de precision. Se
frena el agregado de pilares nuevos y se construye la base de validacion.

Nuevo paquete **`core/validation/`**:

- `corpus.py`: un `LabeledCase` es una transaccion HTTP real mas su
  ground-truth - `expected_rule_ids` (deben detectarse) y
  `forbidden_rule_ids` (NO deben detectarse). Los casos viven en disco
  como JSON (un objeto o una lista por archivo), asi un analista agrega
  casos sin tocar codigo. `load_corpus` carga un archivo o un directorio
  recursivo, ordena por id y rechaza ids duplicados y JSON mal formado.
- `runner.py`: corre el motor real de cada caso (elegido por
  `case.engine` via `SCAN_ENGINES`; hoy "passive", puro y offline) y mide
  TP/FP/FN con definiciones honestas: FP = deteccion en
  `forbidden_rule_ids`, y en modo `--strict` tambien cualquier deteccion
  no etiquetada (menos un set `ignore`). Deriva precision, recall y F1
  por regla y globales.
- `report.py`: render de texto para consola y CI (tabla por regla +
  lista de casos con FN/FP).

A diferencia de los tests unitarios -que prueban que el codigo hace lo
que se escribio- este harness prueba que las DETECCIONES sean correctas
contra un ground-truth conocido. Es la red contra regresiones de
precision/recall y la base de la reproducibilidad.

**Arquitectura para objetivos vivos (fase 2)**: la fuente de casos
(corpus offline) y el motor que los corre (`SCAN_ENGINES`) son dos ejes
desacoplados. Enchufar despues objetivos vivos en Docker (Juice Shop,
DVWA, VAmPI) es implementar una fuente que emita los mismos
`LabeledCase` y alimentar el mismo runner, sin tocar las metricas.

**CLI** (`cli.py`): `validate <corpus>` corre el harness, imprime el
informe y, con `--min-precision` / `--min-recall`, sale 1 si los motores
caen por debajo del umbral (gatea un pipeline de reproducibilidad, igual
que `ci-gate`). `--strict` y `--ignore` controlan el conteo de FP no
etiquetados.

**Corpus** (`validation_corpus/passive/`): 33 casos etiquetados con
ground-truth verificado contra la logica real de las reglas, cubriendo 24
rule_id de 10 familias - practicamente TODAS las reglas pasivas: cookies,
CORS, encabezados de seguridad (HSTS/CSP/clickjacking/nosniff/
Referrer-Policy), divulgacion de informacion (banners de Server/
X-Powered-By, traza de error), contenido mixto, listado de directorios,
JWT (alg=none, secreto HMAC debil, sin exp, vencido, claim sensible), CSRF
(formulario POST sin token), deserializacion insegura (firma Java rO0AB...
en cookie, formato serialize() de PHP en el cuerpo) y ViewState ASP.NET
sin MAC (__VIEWSTATE sin __VIEWSTATEMAC). Cada familia trae positivos (ej. pagina HTML/HTTPS sin ningun header -> los 5
missing-*) y guardas de falsos positivos precisas (pagina endurecida,
frame-ancestors en la CSP en vez de X-Frame-Options, respuesta JSON que no
dispara reglas solo-HTML, Server sin version, "Index of articles" que no
es un autoindex, JWT sano con secreto fuerte, formulario POST con
csrf_token, formulario GET, cookie/cuerpo sin firmas de serializacion,
ViewState con __VIEWSTATEMAC presente). Los JWT se generan con firma HMAC
real (script reproducible) para que el ground-truth sea exacto. El motor
pasivo da 100% precision/recall sobre todos hoy; el test de integracion lo
fija como linea base y vigila que el corpus no se encoja.

### Resultado

Harness verde: `test_validation_harness.py` (carga del corpus, aritmetica
de metricas con motor falso, modo strict, integracion contra el corpus
semilla real) y los tests de `validate` en `test_cli.py`.

## Harness fase 2: objetivos vivos (motor activo)

Segunda fuente del mismo harness: en vez de transacciones grabadas +
motor pasivo, corre el MOTOR ACTIVO contra una app vulnerable REAL
corriendo (Juice Shop, DVWA, VAmPI en Docker, o cualquier base_url
accesible). Envia payloads de verdad y verifica que la deteccion dispare
el rule_id esperado.

Lo clave del diseno: la fuente de casos y las metricas son ejes
separados, asi que la fuente viva REUSA exactamente el scoring de la
offline. Se refactorizo `runner.py` para exponer `score_case` y
`aggregate`, y tanto `run_validation` (offline) como `run_live_validation`
(vivo) producen la misma `ValidationReport`.

- `core/validation/live.py`: `LiveProbe` (una solicitud concreta +
  ground-truth) y `LiveTarget` (name, base_url, probes). `run_live_validation`
  obtiene una linea base de cada probe, corre `ActiveScanEngine.scan_exchange`
  y puntua con las metricas compartidas. `load_live_target` carga el
  objetivo desde JSON, con override de base_url para inyectar el host:puerto
  real del contenedor en tiempo de corrida.
- `core/validation/docker_target.py`: helper OPCIONAL. `docker_available()`
  distingue 'Docker instalado pero demonio apagado' (devuelve False sin
  romper); `DockerTarget` es un context manager que levanta
  `docker run -d --rm -p ...`, espera a que responda y apaga al salir. El
  harness no depende de el: funciona contra cualquier base_url.
- **CLI** `validate-live <objetivo.json> [--base-url URL] [--docker-image
  IMG ...] [--include-mutating] [--min-precision/--min-recall]`. Con
  `--docker-image` levanta el objetivo solo si el demonio esta corriendo;
  si no, avisa y pide `--base-url` a un objetivo levantado a mano.
- `validation_corpus/live/juiceshop.json`: PLANTILLA honesta - define los
  probes pero deja `expected_rule_ids` VACIOS: el ground-truth de una app
  viva es version-dependiente y no se inventa. El flujo es levantar el
  objetivo, correr `validate-live --strict` para ver que dispara cada
  probe, y codificar como expected solo los verdaderos positivos
  confirmados a mano.

Honestidad sobre el entorno: en esta maquina Docker esta instalado pero
el demonio no estaba corriendo, asi que la corrida real contra un
contenedor queda para cuando el usuario levante Docker Desktop. La
maquinaria del harness se verifica igual, SIN Docker, contra un servidor
de laboratorio local deliberadamente vulnerable (el mismo patron que
`test_active_scanner_engine`): se confirma que detecta sqli-error-based y
reflected-xss reales y que respeta las guardas de falsos positivos.

### Resultado

Fase 2 verde: `test_validation_live.py` (motor activo contra lab local,
carga de objetivos, plantilla sin ground-truth inventado, docker_available
no rompe con el demonio apagado).

## Licencias: firma con clave publica (1.0.3)

Al publicar el zip gratuito se detecto un problema real: la clave Pro se
verificaba con un secreto compartido (HMAC) que viajaba dentro del
programa. Como el zip es publico, cualquiera podia extraer ese secreto del
ejecutable y fabricar claves Pro validas; ademas la cadena contenia un
nombre personal. Una auditoria del zip confirmo que no habia otras
credenciales ni llaves privadas, y el log del servidor mostro 3 peticiones
al zip, todas de una sola IP y en una ventana de 3 minutos que coincide con
las pruebas del propio desarrollo (no hay senal de otra descarga).

**Arreglo** (`core/licensing/license_key.py`, `tools/generate_license_key.py`):
las claves pasan a firmarse con Ed25519. La app lleva embebida SOLO la
clave publica, que verifica pero no puede crear claves; la privada vive
unicamente en la maquina de quien emite las licencias
(`~/.vulnforge_license_signing/private_key.pem`, fuera del repo, del zip y
de cualquier carpeta sincronizada) y se crea una sola vez con
`python tools/generate_license_key.py --init`. Si la clave publica embebida
falta o esta mal formada, la verificacion falla cerrada (no acepta nada).
Las claves del esquema anterior ya no se aceptan: no se habia emitido
ninguna a clientes reales. Una clave ahora mide ~200 caracteres (lleva una
firma completa).

**Pruebas nuevas** (`test_license_key.py`, `test_license_store.py`): una
clave firmada por OTRA clave privada es rechazada (el caso del problema
original), las claves del esquema HMAC viejo son rechazadas, el modulo
distribuido no contiene ningun secreto ni clave privada, y la verificacion
falla cerrada sin clave publica. Se corrigio ademas un test viejo que
alteraba el ultimo caracter de la clave: en Base32 sin relleno ese
caracter puede llevar bits de relleno y el test podia no detectar nada.

**Limite que no cambia:** esto impide FABRICAR claves, pero quien modifique
el ejecutable puede saltarse la verificacion (ningun esquema de licencia en
un programa local lo evita). Separar las funciones Pro en un build aparte
es la unica forma de cerrarlo del todo.

## Pro: creacion de tickets en GitHub/Jira (1.1.0)

La pagina publica mostraba que la diferencia real entre Gratis y Pro eran solo
dos funciones (monitoreo continuo e informes con marca propia). Se eligio sumar
una tercera que ya existia y era gratis: **crear tickets en GitHub/Jira** desde
un hallazgo, una funcion de trabajo en equipo. Se dejaron gratis, a proposito,
los motores de analisis, las cadenas de ataque, los paquetes de evidencia
firmados (sostienen el mensaje de "evidencia reproducible"), los perfiles de
escaneo y el SDK de reglas.

El bloqueo sigue el mismo patron que las otras dos funciones Pro, en la
interfaz (`VulnerabilitiesPanel.refresh_license_state`): boton deshabilitado con
un tooltip que explica por que, una segunda barrera en el handler
(`_create_ticket` no pide credenciales ni lanza el hilo sin licencia), y la
ventana principal refresca el panel al cerrar el dialogo de licencia. No se
toco el nucleo (`ProjectManager.create_ticket_for_finding`): el bloqueo es de
interfaz, igual que en monitoreo y white-label. Los handlers de
"terminado/error" dejaron de hacer `setEnabled(True)` a ciegas (podian
reactivar un boton bloqueado) y ahora releen la licencia.

Pruebas: `tests/test_ticket_pro_gate.py` (6), con el panel real en Qt sin
pantalla y los stores apuntando a una carpeta temporal para no tocar
`~/.vulnforge`. Antes no habia pruebas de interfaz para ninguna de las
funciones Pro; solo la CLI (`monitor`) tenia las suyas.

Limite que no cambia: es un bloqueo en el cliente, como los otros dos.
