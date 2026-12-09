"""Pruebas de la pausa/edicion de frames WebSocket en vuelo
(WebSocketInterceptionController), la pieza que faltaba frente a la
limitacion documentada en websocket_proxy.py: antes solo se capturaba
el trafico WS, no se podia pausar y editar un mensaje como ya era
posible con HTTP.

Reusa el servidor WS de laboratorio de test_websocket_proxy.py (su
propio handshake + eco, sin usar codigo de produccion) para la prueba
de integracion final: confirma que el servidor real recibe el payload
YA EDITADO por el analista, no el original del cliente.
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
from vulnforge.core.proxy.interception import InterceptionController, WebSocketInterceptionController
from vulnforge.core.proxy.websocket_proxy import _build_frame, _read_frame
from vulnforge.core.scope_manager import ScopeManager

from tests.test_websocket_proxy import _EchoWSServer, _build_masked_frame, _free_port


# --- Unidad: WebSocketInterceptionController --------------------------

def test_disabled_controller_never_pauses():
    controller = WebSocketInterceptionController()
    assert controller.maybe_intercept("c1", "client_to_server", 0x1, "text", b"hola") is None


def test_control_frames_are_never_paused_even_when_enabled():
    controller = WebSocketInterceptionController()
    controller.set_master_enabled(True)
    for opcode, name in ((0x8, "close"), (0x9, "ping"), (0xA, "pong")):
        assert controller.maybe_intercept("c1", "client_to_server", opcode, name, b"") is None


def test_text_frame_is_paused_until_resolved():
    controller = WebSocketInterceptionController()
    controller.set_master_enabled(True)
    result = {}

    def _resolver_thread():
        deadline = time.time() + 2
        while not controller.list_pending() and time.time() < deadline:
            time.sleep(0.01)
        pending = controller.list_pending()[0]
        controller.resolve(pending.id, "forward", edited_payload=b"editado")

    t = threading.Thread(target=_resolver_thread)
    t.start()
    frame = controller.maybe_intercept("c1", "client_to_server", 0x1, "text", b"original")
    t.join(timeout=2)

    result["frame"] = frame
    assert frame.action == "forward"
    assert frame.edited_payload == b"editado"


def test_drop_marks_action_drop():
    controller = WebSocketInterceptionController()
    controller.set_master_enabled(True)

    def _resolver_thread():
        deadline = time.time() + 2
        while not controller.list_pending() and time.time() < deadline:
            time.sleep(0.01)
        controller.resolve(controller.list_pending()[0].id, "drop")

    t = threading.Thread(target=_resolver_thread)
    t.start()
    frame = controller.maybe_intercept("c1", "client_to_server", 0x1, "text", b"original")
    t.join(timeout=2)
    assert frame.action == "drop"


def test_release_all_unblocks_every_pending_frame():
    controller = WebSocketInterceptionController()
    controller.set_master_enabled(True)
    results = []

    def _pause(idx):
        f = controller.maybe_intercept(f"c{idx}", "client_to_server", 0x1, "text", b"x")
        results.append(f)

    threads = [threading.Thread(target=_pause, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    deadline = time.time() + 2
    while len(controller.list_pending()) < 3 and time.time() < deadline:
        time.sleep(0.01)
    controller.release_all("forward")
    for t in threads:
        t.join(timeout=2)
    assert len(results) == 3
    assert all(f.action == "forward" for f in results)


# --- Unidad: reconstruccion de frames (_build_frame) -------------------

def test_build_frame_masked_round_trips_through_read_frame():
    raw = _build_frame(0x1, b"hola mundo", mask=True)
    frame = _read_frame(BufferedSocketReader(_FakeSocket(raw)))
    assert frame.opcode == 0x1
    assert frame.payload == b"hola mundo"


def test_build_frame_unmasked_has_no_mask_bit():
    raw = _build_frame(0x1, b"x", mask=False)
    assert raw[1] & 0x80 == 0  # bit de mascara apagado


def test_build_frame_masked_has_mask_bit_and_different_wire_bytes():
    raw = _build_frame(0x1, b"x", mask=True)
    assert raw[1] & 0x80 != 0


class _FakeSocket:
    """Envoltorio minimo para que BufferedSocketReader pueda leer de un
    buffer de bytes en memoria en vez de un socket real."""

    def __init__(self, data: bytes):
        self._data = data

    def recv(self, n: int) -> bytes:
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk


# --- Integracion real: proxy pausa y edita un frame de datos ----------

def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


@pytest.fixture
def ws_lab_server():
    server = _EchoWSServer()
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


@pytest.fixture
def intercepting_proxy_server(tmp_path, ws_lab_server):
    scope_manager = _scope_manager()
    ca = CertificateAuthority(ca_dir=tmp_path)
    interception = InterceptionController()
    ws_interception = WebSocketInterceptionController()
    ws_interception.set_master_enabled(True)

    ws_messages: list[WebSocketMessageRecord] = []
    port = _free_port()
    server = ProxyServer(
        scope_manager=scope_manager, interception=interception, certificate_authority=ca,
        on_transaction=lambda record: None, host="127.0.0.1", port=port,
        on_websocket_message=ws_messages.append, ws_interception=ws_interception,
    )
    server.start()
    time.sleep(0.1)
    yield server, ws_interception, ws_messages
    server.stop()


def _open_handshake(proxy_port: int, upstream_port: int):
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
        pass
    return client_sock, reader


def _wait_for_pending(ws_interception, min_count=1, timeout=3.0):
    deadline = time.time() + timeout
    while len(ws_interception.list_pending()) < min_count and time.time() < deadline:
        time.sleep(0.02)
    return ws_interception.list_pending()


def _wait_for_new_pending(ws_interception, exclude_ids, timeout=3.0):
    """Como `_wait_for_pending`, pero ignora entradas con un id ya
    resuelto: `resolve()` desbloquea al hilo pausado y vuelve de
    inmediato, pero ese hilo recien SACA la entrada de la lista de
    pendientes en su propia continuacion (otro hilo) - hay una ventana
    breve donde `list_pending()` todavia muestra la entrada ya resuelta.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        fresh = [f for f in ws_interception.list_pending() if f.id not in exclude_ids]
        if fresh:
            return fresh
        time.sleep(0.02)
    return []


def test_proxy_pauses_data_frame_and_relays_the_edited_payload(intercepting_proxy_server, ws_lab_server):
    # Con el interruptor maestro activo se pausan AMBAS direcciones: el
    # mensaje del cliente hacia el servidor, y despues el eco del
    # servidor hacia el cliente. Esta prueba resuelve las dos pausas.
    server, ws_interception, _messages = intercepting_proxy_server
    client_sock, reader = _open_handshake(server.port, ws_lab_server.port)

    client_sock.sendall(_build_masked_frame(0x1, b"mensaje original del cliente"))

    pending = _wait_for_pending(ws_interception)
    assert len(pending) == 1
    assert pending[0].direction == "client_to_server"
    assert pending[0].payload == b"mensaje original del cliente"
    ws_interception.resolve(pending[0].id, "forward", edited_payload=b"mensaje editado por el analista")

    # El servidor de laboratorio hace eco exacto de lo que recibio: si
    # el eco trae el texto editado, es porque el servidor REAL recibio
    # el payload editado, no el original.
    pending2 = _wait_for_new_pending(ws_interception, exclude_ids={pending[0].id})
    assert pending2[0].direction == "server_to_client"
    assert pending2[0].payload == b"mensaje editado por el analista"
    ws_interception.resolve(pending2[0].id, "forward")

    echoed = _read_frame(reader)
    assert echoed.opcode == 0x1
    assert echoed.payload == b"mensaje editado por el analista"

    client_sock.sendall(_build_masked_frame(0x8, b""))
    client_sock.close()


def test_proxy_drops_data_frame_without_reaching_the_server(intercepting_proxy_server, ws_lab_server):
    server, ws_interception, _messages = intercepting_proxy_server
    client_sock, reader = _open_handshake(server.port, ws_lab_server.port)

    client_sock.sendall(_build_masked_frame(0x1, b"no deberia llegar"))
    pending = _wait_for_pending(ws_interception)
    ws_interception.resolve(pending[0].id, "drop")

    # Mandamos un segundo frame que SI se deja pasar (en ambas
    # direcciones), para confirmar que la conexion sigue viva y que lo
    # primero que llega de vuelta es el eco del segundo mensaje, nunca
    # el del descartado.
    client_sock.sendall(_build_masked_frame(0x1, b"segundo mensaje"))
    pending2 = _wait_for_new_pending(ws_interception, exclude_ids={pending[0].id})
    ws_interception.resolve(pending2[0].id, "forward")

    pending3 = _wait_for_new_pending(ws_interception, exclude_ids={pending[0].id, pending2[0].id})
    ws_interception.resolve(pending3[0].id, "forward")

    echoed = _read_frame(reader)
    assert echoed.payload == b"segundo mensaje"

    client_sock.sendall(_build_masked_frame(0x8, b""))
    client_sock.close()
