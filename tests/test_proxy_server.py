"""Prueba de integracion del proxy: un servidor HTTP real de laboratorio
detras, el ProxyServer en medio, y un cliente de socket crudo haciendo de
navegador. No se interceptan solicitudes (modo pasar-directo) en estas
pruebas; la interceptacion ya se prueba por separado en
test_interception.py.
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

UPSTREAM_HIT_COUNTER = {"count": 0}


class _EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):  # silenciar logs del servidor de prueba
        pass

    def do_GET(self):
        UPSTREAM_HIT_COUNTER["count"] += 1
        body = b'{"ok": true, "path": "%s"}' % self.path.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def upstream_server():
    UPSTREAM_HIT_COUNTER["count"] = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def proxy_server(tmp_path, upstream_server):
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    scope_manager = ScopeManager(rules=[rule], allow_private_targets=True)
    ca = CertificateAuthority(ca_dir=tmp_path)
    interception = InterceptionController()  # sin reglas -> nunca pausa

    records = []
    port = _free_port()
    server = ProxyServer(
        scope_manager=scope_manager,
        interception=interception,
        certificate_authority=ca,
        on_transaction=records.append,
        host="127.0.0.1",
        port=port,
    )
    server.start()
    time.sleep(0.1)
    yield server, records
    server.stop()


def _send_raw_request(proxy_port: int, request_bytes: bytes, timeout: float = 5.0) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(("127.0.0.1", proxy_port))
        sock.sendall(request_bytes)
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


def test_proxy_forwards_in_scope_request(proxy_server, upstream_server):
    server, records = proxy_server
    upstream_port = upstream_server.server_address[1]
    request = (
        f"GET http://127.0.0.1:{upstream_port}/ping HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{upstream_port}\r\n"
        "Connection: close\r\n\r\n"
    ).encode()

    response = _send_raw_request(server.port, request)

    assert response.startswith(b"HTTP/1.1 200")
    assert b'"ok": true' in response
    assert UPSTREAM_HIT_COUNTER["count"] == 1
    assert len(records) == 1
    assert records[0].status_code == 200


def test_proxy_blocks_out_of_scope_request_without_contacting_target(proxy_server, upstream_server):
    server, records = proxy_server
    upstream_port = upstream_server.server_address[1]
    # "fuera-de-alcance.test" no coincide con la unica regla ALLOW ("127.0.0.1").
    request = (
        f"GET http://fuera-de-alcance.test:{upstream_port}/ping HTTP/1.1\r\n"
        f"Host: fuera-de-alcance.test:{upstream_port}\r\n"
        "Connection: close\r\n\r\n"
    ).encode()

    response = _send_raw_request(server.port, request)

    assert response.startswith(b"HTTP/1.1 403")
    assert UPSTREAM_HIT_COUNTER["count"] == 0  # nunca se contacto al servidor real
    assert len(records) == 1
    assert records[0].status_code is None
    assert records[0].error  # motivo del bloqueo registrado
