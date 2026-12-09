"""Relevado transparente de conexiones WebSocket, mas captura de cada
frame para el historial (item "WebSocket" del analisis de brechas frente
a Burp/Caido).

Por defecto el proxy NUNCA reescribe un frame que relaya: los bytes
crudos de cada frame (mascara, longitud, payload) se copian tal cual
entre cliente y servidor real. Cuando `WebSocketInterceptionController`
pausa un frame de datos (texto/binario) y el analista lo edita, el
frame SI se reconstruye desde cero con `_build_frame` - respetando que
el protocolo (RFC 6455) exige que los frames cliente->servidor vayan
enmascarados y los servidor->cliente NO.
"""
from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import threading
from dataclasses import dataclass
from typing import Callable

from vulnforge.core.proxy.http_io import BufferedSocketReader, ConnectionClosed, build_request_bytes
from vulnforge.core.proxy.interception import WebSocketInterceptionController

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OPCODE_NAMES = {
    0x0: "continuation",
    0x1: "text",
    0x2: "binary",
    0x8: "close",
    0x9: "ping",
    0xA: "pong",
}

# (direction, opcode_name, payload_preview, payload_size)
OnMessage = Callable[[str, str, str, int], None]


class WebSocketUpstreamError(Exception):
    """No se pudo abrir (o completar el handshake TLS con) el servidor
    WebSocket real. No es un error del cliente ni del alcance: el
    llamador decide que responderle al cliente (normalmente un 502).
    """


def is_websocket_upgrade(headers: dict) -> bool:
    lower = {k.lower(): v.lower() for k, v in headers.items()}
    return "websocket" in lower.get("upgrade", "") and "upgrade" in lower.get("connection", "")


def compute_accept_key(client_key: str) -> str:
    """Solo se usa en pruebas (para que el servidor de laboratorio pueda
    construir una respuesta de handshake valida); el proxy nunca calcula
    esto el mismo porque nunca genera un handshake, solo lo reenvia.
    """
    # SHA-1 aqui no es criptografico: lo exige textualmente el protocolo
    # WebSocket (RFC 6455) para este calculo puntual del handshake, no se
    # usa para proteger ningun secreto.
    digest = hashlib.sha1((client_key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
    return base64.b64encode(digest).decode("ascii")


@dataclass
class _Frame:
    opcode: int
    payload: bytes
    raw: bytes  # bytes exactos tal como llegaron, para reenviar sin modificar nada


def _read_frame(reader: BufferedSocketReader) -> _Frame:
    first_two = reader.read_exact(2)
    b0, b1 = first_two[0], first_two[1]
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F

    extra = b""
    if length == 126:
        extra = reader.read_exact(2)
        length = int.from_bytes(extra, "big")
    elif length == 127:
        extra = reader.read_exact(8)
        length = int.from_bytes(extra, "big")

    mask_key = reader.read_exact(4) if masked else b""
    payload_raw = reader.read_exact(length) if length else b""
    payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload_raw)) if masked else payload_raw

    return _Frame(opcode=opcode, payload=payload, raw=first_two + extra + mask_key + payload_raw)


def _build_frame(opcode: int, payload: bytes, mask: bool) -> bytes:
    """Reconstruye un frame WS desde cero (usado solo para un frame
    EDITADO por el analista; el relevo normal reenvia `frame.raw` tal
    cual, sin pasar por aqui).
    """
    length = len(payload)
    header = bytes([0x80 | opcode])  # FIN=1 siempre; no se editan frames fragmentados
    if length <= 125:
        header += bytes([(0x80 if mask else 0x00) | length])
    elif length <= 0xFFFF:
        header += bytes([(0x80 if mask else 0x00) | 126]) + length.to_bytes(2, "big")
    else:
        header += bytes([(0x80 if mask else 0x00) | 127]) + length.to_bytes(8, "big")

    if not mask:
        return header + payload
    mask_key = os.urandom(4)
    masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return header + mask_key + masked_payload


def _payload_preview(opcode_name: str, payload: bytes, max_len: int = 2000) -> str:
    if opcode_name == "text":
        return payload.decode("utf-8", errors="replace")[:max_len]
    if not payload:
        return ""
    sample = payload[:32].hex()
    suffix = "..." if len(payload) > 32 else ""
    return f"<{len(payload)} bytes binarios: {sample}{suffix}>"


def _pump(
    reader: BufferedSocketReader,
    dest: socket.socket,
    direction: str,
    on_message: OnMessage,
    stop_event: threading.Event,
    connection_id: str = "",
    ws_interception: WebSocketInterceptionController | None = None,
) -> None:
    mask_towards_dest = direction == "client_to_server"
    try:
        while not stop_event.is_set():
            frame = _read_frame(reader)
            opcode_name = OPCODE_NAMES.get(frame.opcode, f"0x{frame.opcode:x}")
            payload_to_report = frame.payload
            to_send = frame.raw

            if ws_interception is not None:
                pending = ws_interception.maybe_intercept(
                    connection_id, direction, frame.opcode, opcode_name, frame.payload
                )
                if pending is not None:
                    if pending.action == "drop":
                        if frame.opcode == 0x8:  # nunca descartar un close: cerraria mal la conexion
                            to_send = frame.raw
                        else:
                            try:
                                on_message(direction, opcode_name, "<descartado por el analista>", 0)
                            except Exception:  # pragma: no cover
                                pass
                            if frame.opcode == 0x8:
                                break
                            continue
                    elif pending.edited_payload is not None:
                        payload_to_report = pending.edited_payload
                        to_send = _build_frame(frame.opcode, pending.edited_payload, mask_towards_dest)

            dest.sendall(to_send)
            try:
                on_message(direction, opcode_name, _payload_preview(opcode_name, payload_to_report), len(payload_to_report))
            except Exception:  # pragma: no cover - el historial nunca debe tumbar el relevo
                pass
            if frame.opcode == 0x8:  # close
                break
    except (ConnectionClosed, OSError):
        pass
    finally:
        stop_event.set()
        try:
            dest.close()
        except OSError:
            pass


def perform_handshake_and_relay(
    client_sock: socket.socket,
    client_reader: BufferedSocketReader,
    method: str,
    path: str,
    headers: dict,
    host: str,
    port: int,
    use_tls: bool,
    on_message: OnMessage,
    connect_timeout: float = 10.0,
    connection_id: str = "",
    ws_interception: WebSocketInterceptionController | None = None,
) -> None:
    """Abre una conexion NUEVA y propia al servidor WS real, reenvia la
    solicitud de upgrade del cliente tal cual (sin modificar ningun
    encabezado salvo quitar `Proxy-Connection`, que no es valido fuera
    del propio proxy), y reenvia al cliente la respuesta exacta del
    servidor. Solo si esa respuesta es "101 Switching Protocols" arranca
    el relevo bidireccional de frames; en cualquier otro caso, la
    conexion termina ahi (tal como habria terminado sin el proxy en
    medio) sin abrir ningun relevo.
    """
    upstream_headers = {k: v for k, v in headers.items() if k.lower() != "proxy-connection"}

    try:
        raw = socket.create_connection((host, port), timeout=connect_timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            upstream = ctx.wrap_socket(raw, server_hostname=host)
        else:
            upstream = raw
    except OSError as exc:
        raise WebSocketUpstreamError(str(exc)) from exc

    try:
        upstream.settimeout(connect_timeout)
        upstream.sendall(build_request_bytes(method, path, upstream_headers, b""))

        upstream_reader = BufferedSocketReader(upstream)
        status_line = upstream_reader.read_line().decode("latin-1")
        header_lines = [status_line]
        while True:
            line = upstream_reader.read_line()
            if line == b"":
                break
            header_lines.append(line.decode("latin-1"))

        client_sock.sendall(("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1"))

        if " 101 " not in status_line:
            upstream.close()
            return

        upstream.settimeout(None)
        client_sock.settimeout(None)

        stop_event = threading.Event()
        threads = [
            threading.Thread(
                target=_pump,
                args=(client_reader, upstream, "client_to_server", on_message, stop_event),
                kwargs={"connection_id": connection_id, "ws_interception": ws_interception},
                daemon=True,
            ),
            threading.Thread(
                target=_pump,
                args=(BufferedSocketReader(upstream), client_sock, "server_to_client", on_message, stop_event),
                kwargs={"connection_id": connection_id, "ws_interception": ws_interception},
                daemon=True,
            ),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        try:
            upstream.close()
        except OSError:
            pass
