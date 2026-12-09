"""Prueba de integracion real: el proxy reutiliza la conexion TCP hacia
el servidor real entre solicitudes distintas, en vez de abrir una
conexion nueva cada vez (lo que hacia antes, al crear un
`httpx.Client` nuevo -y por lo tanto una conexion nueva- por cada
solicitud).

Se cuenta cuantas conexiones TCP NUEVAS acepta el servidor de
laboratorio (no cuantas solicitudes HTTP recibe) mientras el proxy le
manda 3 solicitudes GET desde 3 conexiones cliente->proxy DISTINTAS
(simulando 3 pestanas/pedidos separados del navegador): si el pool de
conexiones proxy->servidor funciona, las 3 deberian viajar sobre la
MISMA conexion TCP hacia el servidor real.
"""
from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.proxy.certificate_authority import CertificateAuthority
from vulnforge.core.proxy.http_proxy_server import ProxyServer
from vulnforge.core.proxy.interception import InterceptionController
from vulnforge.core.scope_manager import ScopeManager


class _CountingKeepAliveHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 con keep-alive real (necesario para que httpx pueda
    reutilizar la conexion); cuenta conexiones TCP NUEVAS, no
    solicitudes HTTP."""

    protocol_version = "HTTP/1.1"
    connections_opened = 0
    lock = threading.Lock()

    def setup(self):
        super().setup()
        with type(self).lock:
            type(self).connections_opened += 1

    def log_message(self, *_args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def upstream_server():
    _CountingKeepAliveHandler.connections_opened = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CountingKeepAliveHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def proxy_server(upstream_server):
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    scope_manager = ScopeManager(rules=[rule], allow_private_targets=True)
    ca = CertificateAuthority()
    interception = InterceptionController()
    port = _free_port()
    server = ProxyServer(
        scope_manager=scope_manager, interception=interception, certificate_authority=ca,
        on_transaction=lambda _r: None, host="127.0.0.1", port=port,
    )
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


def _send_one_request_through_a_fresh_client_connection(proxy_port: int, upstream_port: int) -> bytes:
    request = (
        f"GET http://127.0.0.1:{upstream_port}/ping HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    ).encode()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(("127.0.0.1", proxy_port))
        sock.sendall(request)
        chunks = []
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        except socket.timeout:
            pass
        return b"".join(chunks)


def test_three_separate_client_connections_reuse_a_single_upstream_connection(
    proxy_server, upstream_server
):
    upstream_port = upstream_server.server_address[1]

    for _ in range(3):
        response = _send_one_request_through_a_fresh_client_connection(proxy_server.port, upstream_port)
        assert response.startswith(b"HTTP/1.1 200")

    deadline = time.time() + 2
    while _CountingKeepAliveHandler.connections_opened < 1 and time.time() < deadline:
        time.sleep(0.02)

    # Antes de este cambio, cada una de las 3 solicitudes abria su propia
    # conexion nueva hacia el servidor real (connections_opened == 3).
    # Con el cliente httpx compartido y su pool de conexiones, las 3
    # viajan sobre la MISMA conexion TCP ya establecida.
    assert _CountingKeepAliveHandler.connections_opened == 1


def test_upstream_client_is_created_on_start_and_closed_on_stop(proxy_server):
    assert proxy_server._upstream_client is not None
    proxy_server.stop()
    assert proxy_server._upstream_client is None
