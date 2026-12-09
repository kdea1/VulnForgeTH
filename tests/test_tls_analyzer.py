"""Pruebas de integracion del TLS Analyzer contra un servidor HTTPS real
de laboratorio: un handshake TLS real, un certificado autofirmado real
(generado con la misma CertificateAuthority de la Fase 2), y deteccion
de que NO es de confianza."""
from __future__ import annotations

import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.proxy.certificate_authority import CertificateAuthority
from vulnforge.core.scope_manager import ScopeManager
from vulnforge.core.tls.analyzer import build_tls_findings, inspect_tls_certificate


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def tls_server(tmp_path):
    ca = CertificateAuthority(ca_dir=tmp_path)
    cert_path, key_path = ca.get_leaf_cert_paths("127.0.0.1")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules, allow_private_targets=True)


def test_inspects_real_self_signed_certificate(tls_server):
    port = tls_server.server_address[1]
    info = inspect_tls_certificate("127.0.0.1", port, _scope_manager())

    assert info.error == ""
    assert info.subject_cn == "127.0.0.1"
    assert info.is_self_signed is False  # firmado por la CA local, no por si mismo
    assert info.trusted is False  # la CA local no esta en el almacen de confianza del sistema
    assert info.verification_error != ""
    assert info.protocol_version is not None
    assert info.days_until_expiry is not None and info.days_until_expiry > 0


def test_build_findings_flags_untrusted_certificate(tls_server):
    port = tls_server.server_address[1]
    info = inspect_tls_certificate("127.0.0.1", port, _scope_manager())
    findings = build_tls_findings(info)

    assert any(f.rule_id == "tls-certificate-not-trusted" for f in findings)
    assert not any(f.rule_id == "tls-certificate-expired" for f in findings)


def test_out_of_scope_target_is_never_contacted(tls_server):
    port = tls_server.server_address[1]
    info = inspect_tls_certificate("127.0.0.1", port, _scope_manager(allow=False))
    assert info.error != ""
    assert "alcance" in info.error.lower()
    assert build_tls_findings(info) == []


def test_unreachable_host_reports_connection_error():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    # Nada escucha en este puerto: debe fallar limpio, no colgarse.
    info = inspect_tls_certificate("127.0.0.1", free_port, _scope_manager(), timeout=3.0)
    assert info.error != ""
