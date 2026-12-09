"""Pruebas del parsing HTTP a nivel de bytes (sin sockets reales)."""
from __future__ import annotations

import pytest

from vulnforge.core.proxy.http_io import (
    BufferedSocketReader,
    ConnectionClosed,
    MalformedRequest,
    build_request_bytes,
    build_response_bytes,
    parse_request_head,
    read_body,
)


class _FakeSocket:
    """Doble de prueba: entrega los bytes dados en trozos via .recv()."""

    def __init__(self, data: bytes, chunk_size: int = 7):
        self._data = data
        self._chunk_size = chunk_size
        self._offset = 0

    def recv(self, _nbytes: int) -> bytes:
        if self._offset >= len(self._data):
            return b""
        chunk = self._data[self._offset : self._offset + self._chunk_size]
        self._offset += len(chunk)
        return chunk


def test_parse_simple_get_request():
    raw = b"GET /ruta?x=1 HTTP/1.1\r\nHost: objetivo.test\r\nX-Custom: valor\r\n\r\n"
    reader = BufferedSocketReader(_FakeSocket(raw))
    method, target, version, headers = parse_request_head(reader)
    assert method == "GET"
    assert target == "/ruta?x=1"
    assert version == "HTTP/1.1"
    assert headers["Host"] == "objetivo.test"
    assert headers["X-Custom"] == "valor"


def test_parse_connect_request():
    raw = b"CONNECT objetivo.test:443 HTTP/1.1\r\nHost: objetivo.test:443\r\n\r\n"
    reader = BufferedSocketReader(_FakeSocket(raw))
    method, target, _version, _headers = parse_request_head(reader)
    assert method == "CONNECT"
    assert target == "objetivo.test:443"


def test_read_body_content_length():
    raw = b"hola mundo"
    reader = BufferedSocketReader(_FakeSocket(raw))
    body = read_body(reader, {"Content-Length": "10"}, max_bytes=1000)
    assert body == b"hola mundo"


def test_read_body_without_length_is_empty():
    reader = BufferedSocketReader(_FakeSocket(b""))
    body = read_body(reader, {}, max_bytes=1000)
    assert body == b""


def test_read_body_chunked():
    raw = b"4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n"
    reader = BufferedSocketReader(_FakeSocket(raw))
    body = read_body(reader, {"Transfer-Encoding": "chunked"}, max_bytes=1000)
    assert body == b"wikipedia"


def test_connection_closed_raised_on_empty_stream():
    reader = BufferedSocketReader(_FakeSocket(b""))
    with pytest.raises(ConnectionClosed):
        reader.read_line()


def test_malformed_request_line():
    reader = BufferedSocketReader(_FakeSocket(b"NOT A VALID LINE\r\n\r\n"))
    with pytest.raises(MalformedRequest):
        parse_request_head(reader)


def test_build_response_and_request_roundtrip_shape():
    resp = build_response_bytes(200, "OK", {"Content-Length": "2"}, b"ok")
    assert resp.startswith(b"HTTP/1.1 200 OK\r\n")
    assert resp.endswith(b"ok")

    req = build_request_bytes("GET", "/x", {"Host": "a.test"}, b"")
    assert req.startswith(b"GET /x HTTP/1.1\r\n")
