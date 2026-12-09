"""Prueba de integracion real: el proxy pausa una RESPUESTA (no la
solicitud), un hilo que simula a la UI la edita, y se verifica que el
cliente recibe la version editada - no la que mando el servidor real.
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


class _EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        body = b"respuesta original del servidor"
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
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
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
    interception.set_master_enabled_response(True)  # solo pausar RESPUESTAS

    records = []
    port = _free_port()
    server = ProxyServer(
        scope_manager=scope_manager, interception=interception, certificate_authority=ca,
        on_transaction=records.append, host="127.0.0.1", port=port,
    )
    server.start()
    time.sleep(0.1)
    yield server, interception, records
    server.stop()


def _recv_all(sock: socket.socket, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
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


def test_response_is_paused_and_client_receives_the_edited_version(proxy_server, upstream_server):
    server, interception, records = proxy_server
    upstream_port = upstream_server.server_address[1]
    request = (
        f"GET http://127.0.0.1:{upstream_port}/ping HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    ).encode()

    client_response_holder: dict[str, bytes] = {}

    def client_thread():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect(("127.0.0.1", server.port))
            sock.sendall(request)
            client_response_holder["raw"] = _recv_all(sock)

    thread = threading.Thread(target=client_thread)
    thread.start()

    # Esperar a que la respuesta real (ya recibida del servidor de
    # laboratorio) quede pausada esperando una decision.
    deadline = time.time() + 5
    while not interception.list_pending() and time.time() < deadline:
        time.sleep(0.02)
    pending = interception.list_pending()
    assert len(pending) == 1
    assert pending[0].stage == "response"
    assert pending[0].status_code == 200
    assert pending[0].body == b"respuesta original del servidor"

    # "La UI" edita el codigo de estado y el cuerpo antes de dejarla pasar.
    edited_headers = dict(pending[0].headers)
    edited_body = b"respuesta editada por el analista"
    edited_headers["Content-Length"] = str(len(edited_body))
    interception.resolve(
        pending[0].id, "forward", edited_status_code=403,
        edited_headers=edited_headers, edited_body=edited_body,
    )

    thread.join(timeout=5)
    raw = client_response_holder.get("raw", b"")
    assert raw.startswith(b"HTTP/1.1 403")
    assert b"respuesta editada por el analista" in raw
    assert b"respuesta original del servidor" not in raw

    # Lo que queda registrado en el historial tambien refleja la edicion,
    # no la respuesta original del servidor.
    assert len(records) == 1
    assert records[0].status_code == 403
    assert records[0].response_body == "respuesta editada por el analista"


def test_dropping_a_paused_response_never_reaches_the_client(proxy_server, upstream_server):
    server, interception, records = proxy_server
    upstream_port = upstream_server.server_address[1]
    request = (
        f"GET http://127.0.0.1:{upstream_port}/ping HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    ).encode()

    client_response_holder: dict[str, bytes] = {}

    def client_thread():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect(("127.0.0.1", server.port))
            sock.sendall(request)
            client_response_holder["raw"] = _recv_all(sock)

    thread = threading.Thread(target=client_thread)
    thread.start()

    deadline = time.time() + 5
    while not interception.list_pending() and time.time() < deadline:
        time.sleep(0.02)
    pending = interception.list_pending()
    assert len(pending) == 1

    interception.resolve(pending[0].id, "drop")
    thread.join(timeout=5)

    raw = client_response_holder.get("raw", b"")
    assert b"respuesta original del servidor" not in raw
    assert raw.startswith(b"HTTP/1.1 502")  # el proxy avisa que se descarto, no inventa un 200


def test_requests_are_not_paused_when_only_response_interception_is_enabled(proxy_server, upstream_server):
    # master_enabled (solicitudes) nunca se activo en este fixture: la
    # solicitud debe pasar directo y solo pausarse la respuesta.
    server, interception, _records = proxy_server
    assert interception.master_enabled is False
    assert interception.master_enabled_response is True
