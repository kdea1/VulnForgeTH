"""Servidor de laboratorio INTENCIONALMENTE vulnerable, para probar
AldaKaer VulnForgeTH contra objetivos reales sin salir de tu propia
maquina.

ADVERTENCIA: este servidor tiene vulnerabilidades reales a proposito
(SQL injection, XSS, SSRF, control de acceso roto, CORS inseguro,
cookies inseguras, claves sensibles expuestas en JSON). Solo escucha en
127.0.0.1 y NUNCA debe exponerse en una red compartida ni en internet.
No es parte del producto AldaKaer VulnForgeTH: es un blanco de practica,
igual que DVWA o Juice Shop, pero propio y minimo (sin dependencias
externas, solo la libreria estandar de Python).

Uso:
    python lab/vulnerable_lab_server.py [puerto]

Por defecto escucha en el puerto 5000. Al arrancar imprime un resumen
de endpoints, tokens de prueba y la regla de alcance recomendada para
AldaKaer VulnForgeTH.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB_PATH = os.path.join(tempfile.gettempdir(), "vulnforge_lab.db")

ADMIN_TOKEN = "admin-token"
USER_TOKEN = "user-token"


def _init_db() -> None:
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, email TEXT)"
    )
    conn.execute(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, amount TEXT)"
    )
    conn.executemany(
        "INSERT INTO users (id, username, password, role, email) VALUES (?, ?, ?, ?, ?)",
        [
            (1, "admin", "SuperClave!2024", "admin", "admin@lab.test"),
            (2, "demo", "demo1234", "user", "demo@lab.test"),
            (3, "otro_usuario", "otraClave99", "user", "otro@lab.test"),
        ],
    )
    conn.executemany(
        "INSERT INTO orders (id, user_id, item, amount) VALUES (?, ?, ?, ?)",
        [
            (100, 2, "Teclado mecanico", "59.99"),
            (101, 3, "Monitor 27 pulgadas", "219.00"),
        ],
    )
    conn.commit()
    conn.close()


def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _html_page(title: str, body: str) -> bytes:
    return (
        f"<html><head><title>{title}</title></head><body>{body}</body></html>"
    ).encode("utf-8")


class LabHandler(BaseHTTPRequestHandler):
    server_version = "VulnForgeLab/0.1.3"  # a proposito: banner con version (info disclosure)

    def log_message(self, fmt, *args):  # silenciar el log por defecto, es ruidoso
        pass

    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        path, qs = parts.path, parse_qs(parts.query)
        handler = self._ROUTES_GET.get(path)
        if handler is None:
            return self._respond(404, "text/plain", b"404 not found")
        handler(self, qs)

    def do_POST(self) -> None:
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw_body = self.rfile.read(length) if length else b""
        if parts.path == "/graphql":
            return self._graphql(raw_body)
        return self._respond(404, "text/plain", b"404 not found")

    # --- Paginas / recursos para el Crawler -----------------------------
    def _home(self, _qs) -> None:
        body = (
            '<a href="/profile?name=invitado">Mi perfil</a> '
            '<a href="/search?q=teclado">Buscar</a> '
            '<a href="/login">Login</a> '
            '<script src="/static/app.js"></script>'
            '<form action="/search" method="get"><input name="q"></form>'
        )
        # Sin X-Frame-Options ni CSP a proposito (hallazgo pasivo esperado).
        self._respond(200, "text/html", _html_page("Lab", body))

    def _robots(self, _qs) -> None:
        port = self.server.server_address[1]
        body = f"User-agent: *\nDisallow: /admin\nSitemap: http://127.0.0.1:{port}/sitemap.xml\n".encode()
        self._respond(200, "text/plain", body)

    def _sitemap(self, _qs) -> None:
        port = self.server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        body = f"<urlset><url><loc>{base}/search?q=demo</loc></url><url><loc>{base}/profile?name=demo</loc></url></urlset>".encode()
        self._respond(200, "text/xml", body)

    def _static_app_js(self, _qs) -> None:
        # Referencia a un endpoint que no esta enlazado desde ninguna pagina:
        # el Crawler deberia descubrirlo via heuristica de JS (Fase 4), y la
        # comparacion de cobertura de API deberia marcarlo como "sombra"
        # (Fase 8) si no esta en la especificacion OpenAPI importada.
        body = b'console.log("app lab"); fetch("/api/internal/debug");'
        self._respond(200, "application/javascript", body)

    def _internal_debug(self, _qs) -> None:
        body = json.dumps({"debug": True, "build": "0.1.3", "db_path_hint": DB_PATH}).encode()
        self._respond(200, "application/json", body)

    # --- SQL Injection (real, sobre SQLite) -------------------------------
    def _search(self, qs) -> None:
        q = qs.get("q", [""])[0]
        conn = _db()
        try:
            # Vulnerable a proposito: concatenacion directa en la consulta SQL.
            cursor = conn.execute(f"SELECT item, amount FROM orders WHERE item LIKE '%{q}%'")
            rows = cursor.fetchall()
            body = "<br>".join(f"{r['item']} - {r['amount']}" for r in rows) or "Sin resultados"
            self._respond(200, "text/html", _html_page("Busqueda", body))
        except sqlite3.OperationalError as exc:
            self._respond(500, "text/plain", f"Error: you have an error in your sql syntax near: {exc}".encode())
        finally:
            conn.close()

    # --- XSS reflejado + cookie insegura ----------------------------------
    def _profile(self, qs) -> None:
        name = qs.get("name", ["invitado"])[0]
        # Vulnerable a proposito: el nombre se refleja SIN escapar.
        body = f"<h1>Hola {name}</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        # Cookie deliberadamente insegura: sin Secure, sin HttpOnly, sin SameSite.
        self.send_header("Set-Cookie", "session=demo123")
        payload = _html_page("Perfil", body)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _login(self, _qs) -> None:
        body = '<form method="post"><input name="user"><input name="pass"></form>'
        self._respond(200, "text/html", _html_page("Login", body))

    # --- API REST: IDOR/BOLA real entre identidades + clave sensible ------
    def _api_users(self, qs) -> None:
        token = self.headers.get("Authorization", "")
        try:
            user_id = int(self.path.rsplit("/", 1)[-1])
        except ValueError:
            return self._respond(400, "text/plain", b"id invalido")

        if token == f"Bearer {ADMIN_TOKEN}":
            allowed = True
        elif token == f"Bearer {USER_TOKEN}":
            allowed = user_id == 2  # el usuario normal solo puede ver su propio id (2)
        else:
            allowed = False

        if not allowed:
            return self._respond(403, "application/json", b'{"error": "forbidden"}')

        conn = _db()
        try:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            return self._respond(404, "application/json", b'{"error": "not found"}')

        # Vulnerable a proposito: la API devuelve la contraseña en texto plano.
        body = json.dumps(
            {"id": row["id"], "username": row["username"], "password": row["password"], "role": row["role"]}
        ).encode()
        self._respond(200, "application/json", body)

    def _admin_panel(self, _qs) -> None:
        token = self.headers.get("Authorization", "")
        if token != f"Bearer {ADMIN_TOKEN}":
            return self._respond(403, "application/json", b'{"error": "forbidden"}')
        self._respond(200, "application/json", b'{"panel": "control total del sistema"}')

    # --- CORS inseguro -----------------------------------------------------
    def _api_public_info(self, _qs) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")  # combinacion invalida/insegura a proposito
        body = b'{"info": "publica"}'
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _api_widget(self, _qs) -> None:
        origin = self.headers.get("Origin", "*")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", origin)  # refleja el Origin a proposito
        self.send_header("Access-Control-Allow-Credentials", "true")
        body = b'{"widget": "datos"}'
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # --- SSRF real -----------------------------------------------------
    def _fetch(self, qs) -> None:
        url = qs.get("url", [""])[0]
        if not url:
            return self._respond(400, "text/plain", b"falta el parametro url")
        try:
            with urllib.request.urlopen(url, timeout=3) as upstream:
                snippet = upstream.read(200)
        except Exception as exc:  # intencional: no se valida el destino (SSRF)
            snippet = str(exc).encode()
        self._respond(200, "text/plain", b"Resultado: " + snippet)

    # --- GraphQL minimo con introspeccion habilitada ----------------------
    def _graphql(self, raw_body: bytes) -> None:
        try:
            payload = json.loads(raw_body or b"{}")
        except ValueError:
            payload = {}
        query = payload.get("query", "")

        if "__schema" in query:
            data = {
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "mutationType": None,
                        "subscriptionType": None,
                        "types": [
                            {"kind": "OBJECT", "name": "Query"},
                            {"kind": "OBJECT", "name": "User"},
                            {"kind": "OBJECT", "name": "Order"},
                        ],
                    }
                }
            }
        elif "__typename" in query:
            data = {"data": {"__typename": "Query"}}
        else:
            data = {"errors": [{"message": "Consulta no reconocida en este laboratorio minimo"}]}

        self._respond(200, "application/json", json.dumps(data).encode())

    # ------------------------------------------------------------------
    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    _ROUTES_GET = {}


LabHandler._ROUTES_GET.update(
    {
        "/": LabHandler._home,
        "/robots.txt": LabHandler._robots,
        "/sitemap.xml": LabHandler._sitemap,
        "/static/app.js": LabHandler._static_app_js,
        "/api/internal/debug": LabHandler._internal_debug,
        "/search": LabHandler._search,
        "/profile": LabHandler._profile,
        "/login": LabHandler._login,
        "/admin/panel": LabHandler._admin_panel,
        "/api/public/info": LabHandler._api_public_info,
        "/api/widget": LabHandler._api_widget,
        "/fetch": LabHandler._fetch,
    }
)
# Rutas con parametro variable (/api/users/<id>) se resuelven aparte:
_ORIGINAL_DO_GET = LabHandler.do_GET


def _do_get_with_dynamic_routes(self) -> None:
    path = urlsplit(self.path).path
    if path.startswith("/api/users/"):
        qs = parse_qs(urlsplit(self.path).query)
        return self._api_users(qs)
    return _ORIGINAL_DO_GET(self)


LabHandler.do_GET = _do_get_with_dynamic_routes


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    _init_db()
    server = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    bound_port = server.server_address[1]

    print("=" * 70)
    print(f"AldaKaer VulnForgeTH - Laboratorio vulnerable en http://127.0.0.1:{bound_port}")
    print("=" * 70)
    print("SOLO escucha en 127.0.0.1. No lo expongas en tu red ni en internet.")
    print()
    print("En VulnForge: crea un proyecto marcando 'Laboratorio local' y agrega")
    print(f"la regla de alcance ALLOW: 127.0.0.1")
    print()
    print("Endpoints para probar cada modulo:")
    print(f"  Dashboard/Crawler : http://127.0.0.1:{bound_port}/            (raiz, con enlaces/robots/sitemap/JS)")
    print(f"  SQL Injection     : http://127.0.0.1:{bound_port}/search?q=teclado")
    print(f"  XSS reflejado     : http://127.0.0.1:{bound_port}/profile?name=invitado")
    print(f"  IDOR/claves JSON  : http://127.0.0.1:{bound_port}/api/users/2")
    print(f"                      (probar tambien /api/users/3 con cada token)")
    print(f"  Endpoint oculto   : http://127.0.0.1:{bound_port}/admin/panel  (no enlazado, 'sombra')")
    print(f"  CORS inseguro     : http://127.0.0.1:{bound_port}/api/public/info")
    print(f"                      http://127.0.0.1:{bound_port}/api/widget")
    print(f"  SSRF              : http://127.0.0.1:{bound_port}/fetch?url=http://127.0.0.1:{bound_port}/")
    print(f"  GraphQL           : http://127.0.0.1:{bound_port}/graphql  (POST)")
    print()
    print("Perfiles de Autenticacion sugeridos (tipo 'bearer'):")
    print(f"  Admin         -> token: {ADMIN_TOKEN}")
    print(f"  Usuario normal-> token: {USER_TOKEN}")
    print("  Comparar permisos sobre: /api/users/3  (Admin ve, Usuario normal NO)")
    print()
    print("Especificacion OpenAPI de ejemplo (deliberadamente incompleta,")
    print("para probar el detector de endpoints 'sombra'): lab/openapi_lab.json")
    print()
    print("Ctrl+C para detener.")
    print("=" * 70)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        if os.path.exists(DB_PATH):
            os.remove(DB_PATH)


if __name__ == "__main__":
    main()
