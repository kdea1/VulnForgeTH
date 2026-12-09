"""Pruebas de core.scanner.smuggling: deteccion de HTTP Request
Smuggling (CL.TE/TE.CL) por temporizacion, contra un servidor TCP
minimo de laboratorio que simula el sintoma observable (colgarse ante
encabezados ambiguos) sin necesidad de levantar una arquitectura real
de dos niveles front-end/back-end.
"""
from __future__ import annotations

import socket
import threading
import time

import pytest

from vulnforge.core.scanner.smuggling import build_smuggling_findings, detect_request_smuggling


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _RawProbeServer(threading.Thread):
    """Responde rapido a una solicitud de control (GET simple) y, si
    `hang_on_probe` es True, se demora deliberadamente antes de
    responder a cualquier solicitud que traiga tanto Content-Length
    como Transfer-Encoding - la forma de nuestros sondeos CL.TE/TE.CL -
    para simular el sintoma observable de un back-end realmente
    vulnerable.
    """

    def __init__(self, hang_on_probe: bool, hang_seconds: float = 6.0):
        super().__init__(daemon=True)
        self.hang_on_probe = hang_on_probe
        self.hang_seconds = hang_seconds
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
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            is_probe = b"Transfer-Encoding: chunked" in data and b"Content-Length: 4" in data
            if is_probe and self.hang_on_probe:
                time.sleep(self.hang_seconds)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


@pytest.fixture
def vulnerable_server():
    server = _RawProbeServer(hang_on_probe=True)
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


@pytest.fixture
def safe_server():
    server = _RawProbeServer(hang_on_probe=False)
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


def test_detects_both_techniques_against_a_server_that_hangs_on_ambiguous_headers(vulnerable_server):
    url = f"http://127.0.0.1:{vulnerable_server.port}/"
    results = detect_request_smuggling(url, wait_seconds=5.0, timing_slack_seconds=2.0)
    techniques = {r.technique for r in results}
    # Este servidor se cuelga ante CUALQUIER solicitud con Content-Length Y
    # Transfer-Encoding juntos, asi que tambien atrapa el sondeo TE.TE (que
    # trae ambos encabezados ademas de la ofuscacion) - ver
    # test_smuggling_te_te.py para la prueba que aisla TE.TE especificamente.
    assert techniques == {"CL.TE", "TE.CL", "TE.TE"}


def test_does_not_flag_a_server_that_always_responds_promptly(safe_server):
    url = f"http://127.0.0.1:{safe_server.port}/"
    results = detect_request_smuggling(url, wait_seconds=5.0, timing_slack_seconds=2.0)
    assert results == []


def test_build_smuggling_findings_reports_potential_confidence_and_evidence(vulnerable_server):
    url = f"http://127.0.0.1:{vulnerable_server.port}/"
    results = detect_request_smuggling(url, wait_seconds=5.0, timing_slack_seconds=2.0)
    findings = build_smuggling_findings(url, results)
    assert len(findings) == 3
    for finding in findings:
        assert finding.confidence == "potential"
        assert finding.category == "HTTP Request Smuggling"
        assert finding.engine == "active"
        assert "no se envio ningun payload de contrabando real" in finding.evidence.lower()


def test_returns_empty_when_host_is_unreachable():
    results = detect_request_smuggling("http://127.0.0.1:1/", wait_seconds=1.0, timing_slack_seconds=0.5)
    assert results == []
