"""Prueba de integracion real: cliente de socket crudo <-> ProxyServer
<-> servidor WS real de laboratorio (su propio handshake + eco). Verifica
que el proxy relaya los frames sin modificarlos y que cada uno queda
registrado en el historial con la direccion y el contenido correctos.
"""
from __future__ import annotations

import base64
import secrets
import socket
import threading
import time

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.proxy.certificate_authority import CertificateAuthority
from vulnforge.core.proxy.http_io import BufferedSocketReader
from vulnforge.core.proxy.http_proxy_server import ProxyServer, WebSocketMessageRecord
from vulnforge.core.proxy.interception import InterceptionController
from vulnforge.core.proxy.websocket_proxy import _read_frame, compute_accept_key
from vulnforge.core.scope_manager import ScopeManager


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _build_unmasked_frame(opcode: int, payload: bytes) -> bytes:
    length = len(payload)
    if length < 126:
        header = bytes([0x80 | opcode, length])
    elif length < 65536:
        header = bytes([0x80 | opcode, 126]) + length.to_bytes(2, "big")
    else:
        header = bytes([0x80 | opcode, 127]) + length.to_bytes(8, "big")
    return header + payload


def _build_masked_frame(opcode: int, payload: bytes) -> bytes:
    mask_key = secrets.token_bytes(4)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    length = len(payload)
    if length < 126:
        header = bytes([0x80 | opcode, 0x80 | length])
    elif length < 65536:
        header = bytes([0x80 | opcode, 0x80 | 126]) + length.to_bytes(2, "big")
    else:
        header = bytes([0x80 | opcode, 0x80 | 127]) + length.to_bytes(8, "big")
    return header + mask_key + masked


class _EchoWSServer(threading.Thread):
    """Servidor WS de laboratorio minimo: completa el handshake el mismo
    (no usa nuestro codigo de produccion) y hace eco de cada frame que
    recibe, con el mismo opcode y el mismo payload.
    """

    def __init__(self):
        super().__init__(daemon=True)
        self.port = _free_port()
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind(("127.0.0.1", self.port))
        self._server_socket.listen(5)
        self._stop = False

    def stop(self):
        self._stop = True
        try:
            self._server_socket.close()
        except OSError:
            pass

    def run(self):
        while not self._stop:
            try:
                conn, _ = self._server_socket.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(10)
            reader = BufferedSocketReader(conn)
            raw_headers = ""
            while True:
                line = reader.read_line()
                if line == b"":
                    break
                raw_headers += line.decode("latin-1") + "\r\n"

            headers = {}
            for line in raw_headers.split("\r\n"):
                if ":" in line:
                    k, _, v = line.partition(":")
                    headers[k.strip().lower()] = v.strip()

            accept = compute_accept_key(headers.get("sec-websocket-key", ""))
            response = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "\r\n"
            ).encode("latin-1")
            conn.sendall(response)

            while True:
                frame = _read_frame(reader)
                if frame.opcode == 0x8:
                    conn.sendall(_build_unmasked_frame(0x8, b""))
                    break
                conn.sendall(_build_unmasked_frame(frame.opcode, frame.payload))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


@pytest.fixture
def ws_lab_server():
    server = _EchoWSServer()
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


@pytest.fixture
def proxy_server(tmp_path, ws_lab_server):
    scope_manager = _scope_manager()
    ca = CertificateAuthority(ca_dir=tmp_path)
    interception = InterceptionController()  # sin reglas -> nunca pausa

    ws_messages: list[WebSocketMessageRecord] = []
    port = _free_port()
    server = ProxyServer(
        scope_manager=scope_manager, interception=interception, certificate_authority=ca,
        on_transaction=lambda record: None, host="127.0.0.1", port=port,
        on_websocket_message=ws_messages.append,
    )
    server.start()
    time.sleep(0.1)
    yield server, ws_messages
    server.stop()


def _open_handshake(proxy_port: int, upstream_port: int) -> tuple[socket.socket, BufferedSocketReader]:
    client_sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    client_sock.settimeout(5)
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    handshake = (
        f"GET http://127.0.0.1:{upstream_port}/chat HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{upstream_port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    ).encode()
    client_sock.sendall(handshake)
    reader = BufferedSocketReader(client_sock)
    status_line = reader.read_line().decode("latin-1")
    assert status_line.startswith("HTTP/1.1 101"), status_line
    while reader.read_line() != b"":
        pass  # consumir el resto de los encabezados del handshake
    return client_sock, reader


def test_websocket_handshake_and_echo_is_relayed_and_recorded(proxy_server, ws_lab_server):
    server, ws_messages = proxy_server
    client_sock, reader = _open_handshake(server.port, ws_lab_server.port)

    client_sock.sendall(_build_masked_frame(0x1, b"hola servidor"))
    echoed = _read_frame(reader)
    assert echoed.opcode == 0x1
    assert echoed.payload == b"hola servidor"

    client_sock.sendall(_build_masked_frame(0x8, b""))
    client_sock.close()

    deadline = time.time() + 3
    while len(ws_messages) < 2 and time.time() < deadline:
        time.sleep(0.05)

    directions = {(m.direction, m.opcode) for m in ws_messages}
    assert ("client_to_server", "text") in directions
    assert ("server_to_client", "text") in directions

    text_messages = [m for m in ws_messages if m.opcode == "text"]
    assert any(m.payload_preview == "hola servidor" for m in text_messages)
    assert all(m.url.startswith("ws://") for m in ws_messages)
    assert len({m.connection_id for m in ws_messages}) == 1  # mismo connection_id en ambas direcciones


def test_websocket_frames_are_relayed_verbatim_not_re_encoded(proxy_server, ws_lab_server):
    server, ws_messages = proxy_server
    client_sock, reader = _open_handshake(server.port, ws_lab_server.port)

    payload = b"\x00\x01\xff binario con bytes crudos"
    client_sock.sendall(_build_masked_frame(0x2, payload))  # binary
    echoed = _read_frame(reader)
    assert echoed.opcode == 0x2
    assert echoed.payload == payload  # el servidor real hizo eco byte-por-byte, sin alterar nada

    client_sock.sendall(_build_masked_frame(0x8, b""))
    client_sock.close()
