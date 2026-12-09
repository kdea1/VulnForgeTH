"""Prueba de integracion: HTTP Request Smuggling conectado al motor de
analisis activo. Verifica el requisito de activacion explicita
(`enable_http_smuggling=False` por defecto) y que, una vez activado,
el motor reporta el hallazgo contra un servidor de laboratorio que se
cuelga ante encabezados Content-Length/Transfer-Encoding ambiguos.
"""
from __future__ import annotations

import socket
import threading
import time

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _HangingServer(threading.Thread):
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
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            if b"Transfer-Encoding: chunked" in data and b"Content-Length: 4" in data:
                time.sleep(6.0)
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
    server = _HangingServer()
    server.start()
    time.sleep(0.1)
    yield server
    server.stop()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def test_smuggling_is_off_by_default(vulnerable_server):
    engine = ActiveScanEngine(_scope_manager())
    url = f"http://127.0.0.1:{vulnerable_server.port}/"
    findings = engine.scan_exchange(
        transaction_id=1, method="GET", url=url, request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="",
    )
    assert not any(f.category == "HTTP Request Smuggling" for f in findings)


def test_smuggling_is_reported_once_explicitly_enabled(vulnerable_server):
    config = ActiveScanConfig(
        enable_sqli=False, enable_xss=False, enable_id_manipulation=False, enable_ssrf=False,
        enable_path_traversal=False, enable_command_injection=False, enable_ssti=False, enable_xxe=False,
        enable_http_smuggling=True, smuggling_wait_seconds=5.0,
    )
    engine = ActiveScanEngine(_scope_manager(), config)
    url = f"http://127.0.0.1:{vulnerable_server.port}/?q=1"
    findings = engine.scan_exchange(
        transaction_id=1, method="GET", url=url, request_headers={}, request_body="",
        baseline_status=200, baseline_response_body="",
    )
    smuggling_findings = [f for f in findings if f.category == "HTTP Request Smuggling"]
    # Este servidor se cuelga ante CUALQUIER Content-Length+Transfer-Encoding
    # juntos, asi que tambien atrapa el sondeo TE.TE (ver test_smuggling_te_te.py
    # para la prueba que aisla esa tecnica especificamente).
    assert {f.rule_id for f in smuggling_findings} == {
        "HTTP_REQUEST_SMUGGLING_CL_TE",
        "HTTP_REQUEST_SMUGGLING_TE_CL",
        "HTTP_REQUEST_SMUGGLING_TE_TE",
    }
