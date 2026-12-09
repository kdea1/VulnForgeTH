# Arquitectura - VulnForgeTH

## Fase 1 (actual)

```
src/vulnforge/
├── main.py                    # Punto de entrada (QApplication)
├── core/
│   ├── models.py              # ORM: Project, ScopeRule, HttpTransaction
│   ├── database.py            # Fabrica de engine/session SQLite por proyecto
│   ├── scope_manager.py       # Control de alcance (deny-by-default)
│   ├── project_manager.py     # Crear/abrir/cerrar proyectos; CRUD de alcance e historial
│   └── http_client.py         # Cliente HTTP async (httpx) con scope obligatorio
├── ui/
│   ├── theme.py                # Stylesheet oscuro (azul electrico / violeta)
│   ├── main_window.py          # Navegacion lateral + QStackedWidget
│   ├── panels/
│   │   ├── dashboard_panel.py
│   │   ├── projects_panel.py
│   │   ├── history_panel.py
│   │   └── repeater_panel.py
│   └── widgets/
│       ├── http_editor.py      # Editor de solicitud + visor de respuesta
│       └── http_worker.py      # QThread para no bloquear la UI al enviar HTTP
└── utils/
    └── logging_config.py       # Logging a archivo + consola, sin credenciales
```

## Principio de seguridad central: ScopeManager

**Ninguna solicitud HTTP sale de la aplicacion sin pasar por
`ScopeManager.assert_allowed(url)`.** Esto se aplica dentro de
`VulnForgeHttpClient.send()`, que es el unico punto de salida HTTP de la
Fase 1. Los futuros modulos (Proxy, Crawler, Intruder) deben reutilizar
este mismo cliente o replicar el mismo chequeo — nunca deben construir su
propio `httpx.AsyncClient` sin pasar por el ScopeManager del proyecto.

Reglas:
- **Deny-by-default**: sin reglas `ALLOW`, no se permite ninguna solicitud.
- Las reglas `DENY` tienen prioridad sobre cualquier `ALLOW` que coincida.
- Las IPs privadas/loopback se bloquean salvo que el proyecto tenga
  `allow_private_targets=True` (modo laboratorio local, explicito).
- El endpoint de metadata en la nube (`169.254.169.254`,
  `metadata.google.internal`) se bloquea **siempre**, incluso en modo
  laboratorio.

## Persistencia

Cada proyecto es un archivo SQLite independiente (`<nombre>.vfproj`) en
`~/.vulnforge/projects/`. Abrir un proyecto solo lee filas: nunca se
ejecuta codigo al importar/abrir un archivo de proyecto.

## Flujo de una solicitud (Repeater, fase 1)

1. El usuario edita metodo/URL/headers/body en `HttpRequestEditor`.
2. Al pulsar "Enviar", `RepeaterPanel` construye un `VulnForgeHttpClient`
   con el `ScopeManager` del proyecto activo.
3. Un `HttpRequestWorker` (QThread) ejecuta `client.send(...)` con
   `asyncio.run(...)` para no bloquear la UI.
4. El resultado se muestra en `HttpResponseViewer` y se persiste como
   `HttpTransaction` con `source="repeater"`.
5. Si `ScopeManager` bloquea la URL, se muestra un error y **no se envia
   nada por la red**.

## Fase 2: Proxy HTTP/HTTPS con interceptacion

```
src/vulnforge/core/proxy/
├── certificate_authority.py  # CA local (3072 bits) + certs hoja por host (cacheados)
├── http_io.py                 # Parsing HTTP a nivel de bytes (sin socket/ssl acoplados)
├── interception.py            # Reglas IGNORE/INTERCEPT + cola pausar/resolver (thread-safe)
└── http_proxy_server.py       # Servidor (1 hilo de accept + 1 hilo por conexion)
src/vulnforge/ui/panels/proxy_panel.py
```

**Arquitectura de hilos.** El proxy usa sockets bloqueantes con un hilo
por conexion (no asyncio), porque simplifica enormemente el upgrade a
TLS en `CONNECT` frente a mezclar `asyncio` con `ssl` a mitad de
conexion. El puente `_ProxyBridge` (una `QObject` con una `Signal`) es la
unica forma en que esos hilos tocan la UI: emitir una señal de Qt desde
otro hilo es seguro, Qt encola la ejecucion del slot en el hilo
principal. **Ningun hilo del proxy escribe directamente sobre un widget
de Qt.**

**MITM HTTPS.** Al recibir `CONNECT host:puerto`, el proxy responde
`200 Connection Established` y envuelve el socket del cliente en TLS
servidor usando un certificado "hoja" para `host`, firmado al vuelo por
la CA local (`CertificateAuthority.get_leaf_cert_paths`). Dentro del
tunel se parsean solicitudes HTTP normales y se reenvian por una
conexion TLS real al servidor remoto. El certificado de la CA **nunca**
se instala automaticamente (ver `INSTALL_INSTRUCTIONS`).

**Alcance.** Igual que en el Repeater, ninguna solicitud sale del proxy
sin pasar por `ScopeManager.check()`. Si esta fuera de alcance, se
responde 403 al cliente directamente desde el proxy y el objetivo real
nunca se contacta (probado en `tests/test_proxy_server.py` contando los
hits al servidor de prueba).

**Interceptacion.** `InterceptionController.maybe_intercept()` bloquea
el hilo de la conexion (nunca el de la UI) con un `threading.Event`
hasta que el usuario resuelve la solicitud pausada desde `ProxyPanel`
(Forward, con o sin ediciones, o Drop).

## Fase 3: Repeater avanzado y comparador

```
src/vulnforge/core/repeater_history.py   # RepeaterEntry + RepeaterHistoryStore (en memoria, compartido)
src/vulnforge/core/response_diff.py      # compare_entries(): status/headers/body, logica pura
src/vulnforge/ui/widgets/repeater_tab.py # Una pestana: editor + respuesta + historial local
src/vulnforge/ui/dialogs/compare_dialog.py
src/vulnforge/ui/panels/repeater_panel.py # Contenedor QTabWidget: + Nueva, Duplicar, Comparar
```

`RepeaterHistoryStore` es un almacen en memoria (no en SQLite) compartido
entre todas las pestanas de una sesion: cada envio desde cualquier
pestana queda disponible para el comparador, identificado por un id
incremental. `compare_entries()` es logica pura (sin Qt) para poder
probarla sin levantar la interfaz: devuelve diferencias de estado,
tamano, tiempo, encabezados (agregados/quitados/cambiados) y un diff
unificado del cuerpo via `difflib`. **No infiere vulnerabilidades**: solo
describe que cambio entre dos respuestas, dejando la interpretacion al
analista (ver seccion 5 de la especificacion original).

## Fase 4: Crawler y mapa de superficie de ataque

```
src/vulnforge/core/crawler/
├── html_parser.py   # Extrae links/forms/scripts/title con html.parser (stdlib)
├── js_scanner.py     # Heuristica por regex: posibles endpoints en archivos JS
└── engine.py          # CrawlEngine: BFS por oleadas, deduplicacion, robots/sitemap
src/vulnforge/ui/panels/crawler_panel.py
```

`CrawlEngine` avanza por oleadas: en cada oleada procesa hasta
`concurrency` URLs en paralelo (un `ThreadPoolExecutor`), y solo
despues de que la oleada completa vuelve al hilo principal para filtrar
los enlaces descubiertos (extension excluida, ya visitado, fuera de
alcance) antes de pasar a la siguiente oleada. Esto evita necesitar
locks para la deduplicacion: el filtrado es secuencial por diseno. El
alcance se comprueba dos veces por URL (antes de encolar y otra vez,
en defensa en profundidad, justo antes de la solicitud real), igual que
en el proxy.

La deduplicacion de **contenido** (no solo de URL) usa un hash SHA-256
del cuerpo: una pagina cuyo contenido ya se vio en otra URL se marca
`is_duplicate` y no se usa para seguir extrayendo enlaces nuevos de
ella (evita explotar combinaciones de parametros que generan la misma
pagina una y otra vez).

El panel Crawler representa lo descubierto como un `QTreeWidget`
(relacion padre -> hijo real de descubrimiento) en vez de un grafo
general, porque el propio crawler corta los ciclos al no volver a
encolar una URL ya visitada: cada nodo tiene, por construccion, un unico
padre. El puente `_CrawlerBridge` (mismo patron que `_ProxyBridge`) es
el unico punto de contacto entre los hilos del `ThreadPoolExecutor` y
los widgets de Qt.

## Fase 5: Motor de analisis pasivo

```
src/vulnforge/core/scanner/finding.py           # Finding + PassiveExchange (dataclasses puras)
src/vulnforge/core/scanner/passive/rules.py      # 5 reglas, cada una documentando su evidencia
src/vulnforge/core/scanner/passive/engine.py     # run_passive_rules(): corre todas las reglas
src/vulnforge/ui/panels/vulnerabilities_panel.py
```

Las reglas son funciones puras `PassiveExchange -> list[Finding]`, sin
Qt ni SQLAlchemy, para poder probarlas sin levantar nada. La tabla
`Finding` en `models.py` es **generica a proposito**: la reutilizaran
tanto el escaner pasivo (Fase 5) como el futuro motor de reglas activas,
en vez de tener un modelo de hallazgos por motor.

Cada `Finding` separa tres conceptos que la especificacion pide no
mezclar: `severity` (que tan grave seria si es real), `confidence`
(que tan solida es la evidencia: `confirmed` / `high_confidence` /
`potential` / `informative` / `not_reproducible`) y `status` (si un
analista ya lo confirmo o descarto — usado en una fase posterior, el
Centro de Evidencias). Una regla que detecta un hecho directamente
observable (falta un encabezado, una cookie no tiene `Secure`) usa
`confirmed`; una que depende de una sola muestra para inferir un
comportamiento general (CORS reflejando el Origin de esta solicitud)
usa `potential` y lo dice explicitamente en la descripcion.

`VulnerabilitiesPanel` corre el escaneo en un `QThread` (puede tardar si
hay mucho historial) y vuelve a leer `project.list_findings()` al
terminar; el re-escaneo de una transaccion reemplaza sus hallazgos
anteriores (`_replace_findings_for_transaction`) para que correr el
escaner varias veces no multiplique filas.

## Fase 6: Motor de analisis activo

```
src/vulnforge/core/scanner/active/
├── injection_points.py  # Extrae y muta puntos de inyeccion (query/form/json)
├── context.py            # ActiveScanContext.send(): alcance + presupuesto obligatorios
├── rules.py               # SQLi, XSS reflejado, manipulacion de ID, SSRF
└── engine.py              # ActiveScanEngine: orquesta las reglas, filtra metodos mutantes
```

A diferencia del escaner pasivo, aqui SI se envian solicitudes nuevas,
por lo que la seguridad del motor (no de cada regla) es la pieza mas
importante: `ActiveScanContext.send()` es el **unico** punto por el que
una regla puede llegar a la red, y aplica el chequeo de alcance y un
presupuesto maximo de solicitudes antes de cada una. `ActiveScanEngine`
ademas descarta por completo escanear metodos no-idempotentes
(`POST`/`PUT`/`DELETE`) salvo que `include_mutating_methods=True`, una
decision de diseno deliberada: mutar parametros de una solicitud que
cambia estado podria tener efectos no deseados, asi que requiere que el
usuario lo pida explicitamente (y la UI pide una confirmacion extra).

**SSRF sin collaborator externo.** En vez de depender de un servicio de
terceros (Burp Collaborator, interact.sh), `rules.run_ssrf_checks`
levanta un `http.server` minimo en `127.0.0.1` dentro del propio
proceso, sustituye el parametro por la URL de ese listener, y espera un
corto tiempo a ver si el backend objetivo lo contacta. Esto solo puede
funcionar (y solo se intenta) cuando el `ScopeManager` del proyecto
permite destinos loopback (`allow_private_targets=True`, modo
laboratorio) — el mismo mecanismo de seguridad construido en la Fase 1
es lo que decide si este chequeo puede correr, sin que `rules.py` tenga
que reimplementar esa logica.

**Manipulacion de ID vs. IDOR real.** `run_id_manipulation_checks` es
deliberadamente honesto sobre su propio limite: cambiar un ID y obtener
otro 200 con las mismas credenciales demuestra que el recurso existe,
no que haya una violacion de autorizacion entre usuarios. El hallazgo
que genera lo dice explicitamente en `description` y queda en
`ConfidenceLevel.POTENTIAL`. La confirmacion real (BOLA) necesita
comparar dos identidades distintas, lo que llega con los perfiles de
autenticacion de una fase posterior.

`Finding.engine` ("passive" | "active") permite que ambos motores
compartan la misma tabla sin pisarse: `_replace_findings_for_transaction`
solo reemplaza los hallazgos del motor que acaba de correr.

## Fase 7: Intruder

```
src/vulnforge/core/intruder/
├── payload_sets.py       # Diccionarios integrados (numeros, limites, SQL, XSS, path traversal, tipos)
├── attack_generator.py    # sniper/pitchfork/cluster_bomb - logica pura, sin red
└── engine.py               # IntruderEngine: concurrencia, rate limit, presupuesto, cancelacion
src/vulnforge/ui/panels/intruder_panel.py
```

El Intruder reutiliza `core.scanner.active.injection_points` (de la
Fase 6) para detectar posiciones y para mutarlas (`apply_payload`): no
hay dos implementaciones distintas de "donde esta un parametro en una
solicitud". Cada `IntruderPosition` envuelve un `InjectionPoint` ya
detectado mas la lista de payloads que el analista le asigno.

`attack_generator.py` es deliberadamente logica pura (genera
diccionarios `{nombre_posicion: valor}` sin tocar la red), lo que
permite probar exhaustivamente sniper/pitchfork/cluster_bomb sin
levantar nada. `IntruderEngine` es quien aplica la seguridad: un
`httpx.Client` compartido entre los hilos de un `ThreadPoolExecutor`
(con `concurrency` como limite de hilos), un candado de velocidad
opcional (`requests_per_second`), y sobre todo `max_total_requests`
como limite **duro** aplicado ANTES de enviar nada (`cluster_bomb`
puede generar un numero de combinaciones que crece muy rapido). Cada
solicitud individual pasa por `ScopeManager.check()` igual que en el
resto del motor.

En la UI, los resultados se guardan directamente en cada
`QTableWidgetItem` via `Qt.ItemDataRole.UserRole` en vez de un
diccionario indexado por numero de fila: como la tabla tiene
`setSortingEnabled(True)` (el analista ordena por longitud/estado/
tiempo para encontrar anomalias, el mismo flujo de trabajo que un
Intruder profesional), un diccionario por indice de fila quedaria
desincronizado en cuanto el usuario hiciera clic en un encabezado para
ordenar.

## Fase 8: API Security (OpenAPI/Swagger, REST, GraphQL)

```
src/vulnforge/core/api/
├── openapi_importer.py  # Parsea OpenAPI 3.x / Swagger 2.0 (JSON o YAML), logica pura
├── coverage.py            # Documentado vs. probado vs. "sombra" (no documentado)
├── rest_analyzer.py        # Claves JSON sensibles expuestas (pasivo)
└── graphql_analyzer.py      # Deteccion + introspeccion GraphQL (2 solicitudes de solo lectura)
src/vulnforge/ui/panels/api_security_panel.py
```

`openapi_importer.parse_openapi()` es logica pura (nunca toca la red):
detecta OpenAPI 3.x vs Swagger 2.0 por la clave de nivel superior
(`openapi` vs `swagger`), autodetecta JSON vs YAML por el primer
caracter no blanco si no se indica, y construye un `OpenApiSpec` con
cada endpoint, sus parametros (heredando los de nivel de ruta) y los
esquemas de seguridad (heredando la seguridad global cuando la
operacion no declara una propia). `ProjectManager.save_api_spec()`
**valida antes de persistir**: nunca se guarda en la base de datos una
especificacion que no se pueda parsear.

`coverage.compute_coverage()` convierte cada plantilla de ruta
(`/users/{id}`) en una regex (`path_template_to_regex`) para poder
hacer match contra URLs concretas observadas (`/users/42`) sin
necesitar un router HTTP completo. Lo observado que no hace match con
ningun endpoint documentado se reporta igual, como entradas
`documented=False` - son las rutas "sombra" que la especificacion
original pide detectar explicitamente.

`graphql_analyzer.py` es el unico modulo de esta fase que SI hace red:
primero una consulta minima (`{__typename}`) para detectar si el
endpoint es GraphQL, y solo si lo es, la consulta de introspeccion
estandar. Ambas pasan por `ScopeManager.check()` antes de enviarse.
`build_graphql_findings()` nunca marca el hallazgo como confirmado:
siempre `ConfidenceLevel.INFORMATIVE`, siguiendo al pie de la letra la
advertencia de la especificacion original sobre que la introspeccion
habilitada no es, por si sola, una vulnerabilidad.

Los hallazgos de esta fase usan `Finding.engine = "api"` (un tercer
valor junto a "passive" y "active"), lo que confirma que el diseño de
`Finding` desde la Fase 5 era lo bastante generico para una tercera
superficie de analisis sin tocar el modelo de datos.

## Fase 9: Autenticacion y comparacion de permisos

```
src/vulnforge/core/auth/
├── profile_builder.py  # auth_type + valor -> dict de encabezados
├── session_check.py     # Una solicitud: 401/403 probable = sesion vencida
└── comparison.py          # Compara la MISMA solicitud con dos identidades
src/vulnforge/ui/panels/auth_panel.py
```

Esta fase cierra una deuda abierta desde la Fase 6: `comparison.
compare_profiles_on_request()` envia la solicitud exacta (mismo
metodo/URL/parametros/cuerpo) una vez por perfil, y compara el
resultado real. Cuando un perfil obtiene 2xx y el otro 401/403 para
esa misma peticion, es evidencia solida de una diferencia de
autorizacion real entre dos identidades — a diferencia de
`id-manipulation-same-identity` (Fase 6), que solo podia probar con
una identidad y por eso quedaba en `POTENTIAL`. Aqui el hallazgo
(`authz-profile-access-difference`) sube a `HIGH_CONFIDENCE`, pero
nunca a `CONFIRMED`: la descripcion es explicita en que una sola
muestra no sustituye revisar si esa diferencia es realmente un bug o
el comportamiento esperado para ese recurso en particular.

**Redaccion de credenciales.** `AuthProfile.headers` guarda el valor
real (igual que ya se hace con `request_headers` en `HttpTransaction`
desde la Fase 1), pero la UI nunca lo vuelve a mostrar: la tabla de
perfiles siempre pasa los encabezados por `redact_headers()` (de
`core.http_client`, ya existente desde la Fase 1) antes de pintarlos.
El campo de texto del formulario usa `EchoMode.Password` mientras se
escribe. No hay cifrado adicional de la base de datos del proyecto en
si — se documenta como limitacion, no se simula una proteccion que no
existe.

**Mismo patron de seguridad que el resto del motor:** por defecto solo
se comparan metodos idempotentes (GET/HEAD) salvo
`include_mutating_methods=True` explicito, y `ScopeManager.check()` se
evalua antes de cada solicitud de comparacion.

## Lo que NO esta implementado todavia

Interceptacion de respuestas, flujos OAuth2/OIDC asistidos (login
automatico, refresh de tokens), cifrado en reposo de la base de datos
del proyecto, XXE/Command Injection/SSTI/Path Traversal, limites de
profundidad/complejidad de GraphQL, generacion automatica de casos de
prueba desde un esquema OpenAPI, un editor de posiciones con
marcadores de texto crudo (`§...§`) para el Intruder, sistema de
reglas/extensiones con sandboxing, centro de evidencias (confirmar/
descartar hallazgos desde la UI), informes, TLS/JS/DNS analyzers, y
correr cualquiera de los motores sobre lo descubierto por el Crawler
(hoy todos operan sobre `HttpTransaction` o sobre una solicitud/URL
que el analista escribe manualmente). Ver `ROADMAP.md`.
