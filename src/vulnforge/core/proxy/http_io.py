"""Parsing HTTP a nivel de bytes sobre un socket (plano o TLS).

Estas funciones son deliberadamente independientes de `socket`/`ssl`: solo
necesitan un objeto con `.recv(nbytes) -> bytes`, por lo que el mismo
codigo sirve para la conexion plana del cliente y para el socket envuelto
en TLS tras un CONNECT, y se puede probar con un doble de prueba simple.
"""
from __future__ import annotations

MAX_HEADER_LINE = 16 * 1024
MAX_HEADERS = 200


class ConnectionClosed(Exception):
    """El peer cerro la conexion antes de completar un mensaje HTTP."""


class MalformedRequest(Exception):
    """La linea de solicitud o los encabezados no son HTTP valido."""


class BufferedSocketReader:
    """Envuelve un socket con `.recv()` y ofrece lectura por lineas/bytes."""

    def __init__(self, sock):
        self._sock = sock
        self._buffer = b""

    def _fill(self, nbytes: int = 4096) -> None:
        chunk = self._sock.recv(nbytes)
        if not chunk:
            raise ConnectionClosed("El peer cerro la conexion.")
        self._buffer += chunk

    def read_line(self) -> bytes:
        while b"\r\n" not in self._buffer:
            if len(self._buffer) > MAX_HEADER_LINE:
                raise MalformedRequest("Linea demasiado larga.")
            self._fill()
        line, _, rest = self._buffer.partition(b"\r\n")
        self._buffer = rest
        return line

    def read_exact(self, nbytes: int) -> bytes:
        while len(self._buffer) < nbytes:
            self._fill()
        data, rest = self._buffer[:nbytes], self._buffer[nbytes:]
        self._buffer = rest
        return data

    def peek_has_data(self) -> bool:
        """True si ya hay bytes del siguiente mensaje en el buffer."""
        return len(self._buffer) > 0


def parse_request_head(reader: BufferedSocketReader) -> tuple[str, str, str, dict[str, str]]:
    """Lee la linea de solicitud y los encabezados. Devuelve
    (method, target, http_version, headers) con headers en orden de
    insercion y claves tal como llegaron (no normalizadas a minusculas).
    """
    request_line = reader.read_line().decode("latin-1")
    parts = request_line.split(" ")
    if len(parts) != 3:
        raise MalformedRequest(f"Linea de solicitud invalida: {request_line!r}")
    method, target, version = parts

    headers: dict[str, str] = {}
    for _ in range(MAX_HEADERS):
        line = reader.read_line()
        if line == b"":
            break
        decoded = line.decode("latin-1")
        if ":" not in decoded:
            raise MalformedRequest(f"Encabezado invalido: {decoded!r}")
        key, _, value = decoded.partition(":")
        headers[key.strip()] = value.strip()
    else:
        raise MalformedRequest("Demasiados encabezados.")

    return method, target, version, headers


def read_body(reader: BufferedSocketReader, headers: dict[str, str], max_bytes: int) -> bytes:
    """Lee el cuerpo segun Content-Length o Transfer-Encoding: chunked.

    Si no hay ninguno de los dos, se asume cuerpo vacio (correcto para
    GET/HEAD y para la mayoria de las solicitudes de navegador).
    """
    lower_headers = {k.lower(): v for k, v in headers.items()}

    if lower_headers.get("transfer-encoding", "").lower() == "chunked":
        return _read_chunked_body(reader, max_bytes)

    content_length = lower_headers.get("content-length")
    if content_length is None:
        return b""

    try:
        length = int(content_length)
    except ValueError:
        raise MalformedRequest(f"Content-Length invalido: {content_length!r}")

    length = min(length, max_bytes)
    return reader.read_exact(length) if length > 0 else b""


def _read_chunked_body(reader: BufferedSocketReader, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = reader.read_line().split(b";")[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            raise MalformedRequest(f"Tamano de chunk invalido: {size_line!r}")
        if chunk_size == 0:
            # Consumir trailers opcionales hasta la linea vacia final.
            while reader.read_line() != b"":
                pass
            break
        data = reader.read_exact(chunk_size)
        reader.read_exact(2)  # CRLF final del chunk
        total += chunk_size
        if total > max_bytes:
            raise MalformedRequest("Cuerpo chunked excede el limite configurado.")
        chunks.append(data)
    return b"".join(chunks)


def build_response_bytes(
    status_code: int, reason: str, headers: dict[str, str], body: bytes
) -> bytes:
    lines = [f"HTTP/1.1 {status_code} {reason}".encode("latin-1")]
    for key, value in headers.items():
        lines.append(f"{key}: {value}".encode("latin-1"))
    lines.append(b"")
    lines.append(b"")
    return b"\r\n".join(lines) + body


def build_request_bytes(
    method: str, target: str, headers: dict[str, str], body: bytes
) -> bytes:
    lines = [f"{method} {target} HTTP/1.1".encode("latin-1")]
    for key, value in headers.items():
        lines.append(f"{key}: {value}".encode("latin-1"))
    lines.append(b"")
    lines.append(b"")
    return b"\r\n".join(lines) + body
