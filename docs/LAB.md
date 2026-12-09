# Laboratorio local para probar VulnForgeTH

`lab/vulnerable_lab_server.py` es un servidor HTTP **intencionalmente
vulnerable** (sin dependencias nuevas, solo la libreria estandar de
Python) pensado para ejercitar cada modulo de la aplicacion contra un
objetivo real que corre en tu propia maquina. Nunca lo expongas fuera
de `127.0.0.1`.

## 1. Arrancarlo

```bash
python lab/vulnerable_lab_server.py
```

Por defecto escucha en el puerto 5000 (podes pasar otro puerto como
argumento). Al arrancar imprime la lista completa de endpoints, los
tokens de prueba y la regla de alcance recomendada.

## 2. Arrancar VulnForgeTH

**PowerShell:**
```powershell
$env:PYTHONPATH="src"; .\.venv\Scripts\python.exe -m vulnforge.main
```

**CMD:**
```cmd
set PYTHONPATH=src && .venv\Scripts\python.exe -m vulnforge.main
```

## 3. Crear el proyecto

En **Proyectos**: crear uno nuevo marcando **"Laboratorio local"**
(esto permite apuntar a `127.0.0.1`, que por defecto esta bloqueado).
Agregar una regla de alcance **ALLOW** con host `127.0.0.1`.

## 4. Un recorrido por fase

| Fase / Panel | Que probar |
|---|---|
| **Repeater** | `GET http://127.0.0.1:5000/search?q=teclado'` -> deberia dar error 500 con un mensaje de error SQL. Comparar contra `q=teclado` (sin comilla). |
| **Proxy** | Configurar el navegador para usar `127.0.0.1:8080`, exportar e instalar el certificado CA, y navegar `http://127.0.0.1:5000/` para ver el trafico interceptado. |
| **Crawler** | URL inicial `http://127.0.0.1:5000/`, profundidad 2-3. Deberia descubrir `/profile`, `/search`, `/login`, `/static/app.js`, y via la heuristica de JS, `/api/internal/debug` (nunca enlazado desde HTML). Tambien debe leer `robots.txt` y seguir el `Sitemap:`. |
| **Vulnerabilidades (pasivo)** | Despues de generar algo de trafico (Repeater/Proxy/Crawler), "Escanear historial (pasivo)". Deberia marcar: falta de CSP/X-Frame-Options/HSTS en `/`, la cookie de `/profile` sin Secure/HttpOnly/SameSite, y el banner `Server: VulnForgeLab/0.1.3`. |
| **Vulnerabilidades (activo)** | "Escanear activamente" sobre el historial. `/search?q=...` deberia confirmar `sqli-error-based`. `/profile?name=...` deberia confirmar `reflected-xss`. |
| **API Security** | Importar `lab/openapi_lab.json`. Navegar o repetir solicitudes a `/admin/panel` y `/api/internal/debug` (no estan en el spec) y despues "Comparar con HTTP History": deberian aparecer como **"usados pero NO documentados"**. "Escanear HTTP History" (REST) deberia encontrar la `password` expuesta en `/api/users/2`. Probar el endpoint GraphQL `http://127.0.0.1:5000/graphql`: deberia confirmar introspeccion habilitada. |
| **Autenticacion** | Crear dos perfiles tipo `bearer`: "Admin" con valor `admin-token`, "Usuario normal" con valor `user-token`. Comparar permisos sobre `GET http://127.0.0.1:5000/api/users/3`: Admin deberia dar 200, Usuario normal 403 -> hallazgo de alta confianza (`authz-profile-access-difference`). Sobre `/api/users/2` ambos dan 200 (es el usuario propio). |
| **Intruder** | Pegar `GET http://127.0.0.1:5000/search?q=1` en el Intruder, detectar posiciones, marcar `q`, cargar el diccionario integrado `caracteres_especiales_sql`, modo sniper. Deberian verse respuestas 500 para los payloads con comillas. |
| **SSRF (manual)** | `GET http://127.0.0.1:5000/fetch?url=http://127.0.0.1:5000/robots.txt` desde el Repeater: el servidor del laboratorio hace la solicitud saliente el mismo. Para que el escaner **activo** lo confirme automaticamente, el parametro debe llamarse algo como `url` (ya lo es) y el proyecto debe estar en modo laboratorio (ya lo esta). |

## 5. Cuentas y tokens de prueba

| Usuario | Token (`Authorization: Bearer ...`) | Rol |
|---|---|---|
| admin | `admin-token` | admin (ve cualquier `/api/users/{id}`, y `/admin/panel`) |
| demo | `user-token` | normal (solo ve `/api/users/2`, su propio id) |

## 6. Detener y limpiar

`Ctrl+C` en la terminal del laboratorio. Borra automaticamente su base
de datos temporal al salir. No afecta a tus proyectos de VulnForge
(viven en `~/.vulnforge/projects/`, separados por completo).
