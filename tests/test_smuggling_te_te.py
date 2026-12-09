"""Pruebas de la variante TE.TE (desync por ofuscacion de
Transfer-Encoding) de core.scanner.smuggling: un servidor TCP minimo
que se cuelga SOLO ante un encabezado Transfer-Encoding duplicado/
ofuscado (nunca ante CL.TE/TE.CL normales, que traen un unico
Transfer-Encoding bien formado), y su contraparte que nunca se cuelga -
aislando especificamente la deteccion de TE.TE de las otras dos
tecnicas (ya cubiertas en test_smuggling.py)."""
from __future__ import annotations

import socket
import threading
import time

import pytest

from vulnforge.core.scanner.smuggling import detect_request_smuggling


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _TeTeProbeServer(threading.Thread):
    def __init__(self, hang_on_obfuscated_te: bool, hang_seconds: float = 6.0):
        super().__init__(daemon=True)
        self.hang_on_obfuscated_te = hang_on_obfuscated_te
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
            lower = data.lower()
            te_header_count = lower.count(b"transfer-encoding")
            is_obfuscated = (
                te_header_count >= 2
                or b"transfer-encoding :" in lower  # espacio antes de los dos puntos
                or b"transfer-encoding:\tchunked" in lower  # tab en vez de espacio
            )
            if is_obfuscated and self.hang_on_obfuscated_te:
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
def vulnerable_te_te_server():
    server = _TeTeProbeServer(hang_on_obfuscated_te=True)
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


@pytest.fixture
def safe_te_te_server():
    server = _TeTeProbeServer(hang_on_obfuscated_te=False)
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


def test_detects_te_te_when_server_hangs_only_on_obfuscated_header(vulnerable_te_te_server):
    url = f"http://127.0.0.1:{vulnerable_te_te_server.port}/"
    results = detect_request_smuggling(url, wait_seconds=5.0, timing_slack_seconds=2.0)
    te_te_results = [r for r in results if r.technique == "TE.TE"]
    assert len(te_te_results) == 1
    assert te_te_results[0].variant  # se identifico CUAL de las 3 variantes de ofuscacion
    # CL.TE/TE.CL traen un unico Transfer-Encoding bien formado - no deberian activar este servidor.
    assert not any(r.technique in ("CL.TE", "TE.CL") for r in results)


def test_no_false_positive_against_server_that_never_hangs(safe_te_te_server):
    url = f"http://127.0.0.1:{safe_te_te_server.port}/"
    results = detect_request_smuggling(url, wait_seconds=5.0, timing_slack_seconds=2.0)
    assert results == []


def test_te_te_finding_mentions_the_variant_in_evidence(vulnerable_te_te_server):
    from vulnforge.core.scanner.smuggling import build_smuggling_findings

    url = f"http://127.0.0.1:{vulnerable_te_te_server.port}/"
    results = detect_request_smuggling(url, wait_seconds=5.0, timing_slack_seconds=2.0)
    findings = build_smuggling_findings(url, results)
    te_te_finding = next(f for f in findings if "TE.TE" in f.title)
    assert "TE.TE (" in te_te_finding.evidence  # el nombre de la variante de ofuscacion aparece
