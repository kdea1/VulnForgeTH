"""Pruebas del motor de Match & Replace (core.proxy.match_replace).

La parte unitaria (pura, sin red) cubre las reglas en aislamiento. El
test de integracion final levanta un ProxyServer real contra un
servidor HTTP de laboratorio para probar, de punta a punta, que una
regla de Match & Replace modifica de verdad el trafico que pasa por el
proxy (no solo que la funcion pura hace lo esperado).
"""
from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import (
    MatchReplaceRule,
    MatchReplaceStage,
    MatchReplaceTarget,
    ScopeRule,
    ScopeRuleType,
)
from vulnforge.core.proxy.certificate_authority import CertificateAuthority
from vulnforge.core.proxy.http_proxy_server import ProxyServer
from vulnforge.core.proxy.interception import InterceptionController
from vulnforge.core.proxy.match_replace import (
    MatchReplaceEngine,
    apply_rules_to_request,
    apply_rules_to_response,
)
from vulnforge.core.scope_manager import ScopeManager


def _rule(**kwargs) -> MatchReplaceRule:
    defaults = dict(
        id=1, project_id=1, enabled=True, stage=MatchReplaceStage.REQUEST,
        target=MatchReplaceTarget.HEADER, match_pattern="", replace_with="",
        host_pattern="*", note="",
    )
    defaults.update(kwargs)
    return MatchReplaceRule(**defaults)


# --- Unidad: reglas sobre requests ------------------------------------

def test_header_rule_rewrites_matching_header_value():
    rules = [_rule(target=MatchReplaceTarget.HEADER, match_pattern="Authorization: .*",
                    replace_with="Authorization: Bearer injected")]
    url, headers, body = apply_rules_to_request(
        rules, "objetivo.test", "http://objetivo.test/api", {"Authorization": "Bearer old"}, b""
    )
    assert headers["Authorization"] == "Bearer injected"


def test_url_rule_only_applies_to_request_stage():
    rules = [_rule(stage=MatchReplaceStage.REQUEST, target=MatchReplaceTarget.URL,
                    match_pattern="staging", replace_with="prod")]
    url, headers, body = apply_rules_to_request(
        rules, "objetivo.test", "http://staging.objetivo.test/api", {}, b""
    )
    assert url == "http://prod.objetivo.test/api"


def test_body_rule_rewrites_text_body():
    rules = [_rule(target=MatchReplaceTarget.BODY, match_pattern="secreto123", replace_with="***")]
    url, headers, body = apply_rules_to_request(rules, "objetivo.test", "http://x/", {}, b"token=secreto123")
    assert body == b"token=***"


def test_disabled_rule_is_ignored():
    rules = [_rule(enabled=False, target=MatchReplaceTarget.BODY, match_pattern="x", replace_with="y")]
    _, _, body = apply_rules_to_request(rules, "objetivo.test", "http://x/", {}, b"x")
    assert body == b"x"


def test_rule_only_applies_to_matching_host_pattern():
    rules = [_rule(host_pattern="*.otro.test", target=MatchReplaceTarget.BODY,
                    match_pattern="x", replace_with="y")]
    _, _, body = apply_rules_to_request(rules, "objetivo.test", "http://x/", {}, b"x")
    assert body == b"x"


def test_response_stage_rule_does_not_apply_during_request():
    rules = [_rule(stage=MatchReplaceStage.RESPONSE, target=MatchReplaceTarget.BODY,
                    match_pattern="x", replace_with="y")]
    _, _, body = apply_rules_to_request(rules, "objetivo.test", "http://x/", {}, b"x")
    assert body == b"x"


def test_invalid_regex_does_not_crash_and_leaves_value_unchanged():
    rules = [_rule(target=MatchReplaceTarget.BODY, match_pattern="(unclosed", replace_with="y")]
    _, _, body = apply_rules_to_request(rules, "objetivo.test", "http://x/", {}, b"original")
    assert body == b"original"


def test_binary_body_is_left_untouched():
    rules = [_rule(target=MatchReplaceTarget.BODY, match_pattern="a", replace_with="b")]
    binary = b"\xff\xfe\x00\x01"
    _, _, body = apply_rules_to_request(rules, "objetivo.test", "http://x/", {}, binary)
    assert body == binary


# --- Unidad: reglas sobre responses -----------------------------------

def test_response_header_rule_rewrites_header():
    rules = [_rule(stage=MatchReplaceStage.RESPONSE, target=MatchReplaceTarget.HEADER,
                    match_pattern="Server: .*", replace_with="Server: oculto")]
    headers, body = apply_rules_to_response(rules, "objetivo.test", {"Server": "nginx/1.2"}, b"")
    assert headers["Server"] == "oculto"


def test_response_body_rule_rewrites_text():
    rules = [_rule(stage=MatchReplaceStage.RESPONSE, target=MatchReplaceTarget.BODY,
                    match_pattern="interno.corp", replace_with="publico.test")]
    headers, body = apply_rules_to_response(rules, "objetivo.test", {}, b"ver mas en interno.corp")
    assert body == b"ver mas en publico.test"


# --- MatchReplaceEngine (thread-safe wrapper) --------------------------

def test_engine_applies_currently_set_rules():
    engine = MatchReplaceEngine()
    engine.set_rules([_rule(target=MatchReplaceTarget.BODY, match_pattern="a", replace_with="b")])
    _, _, body = engine.apply_request("h", "http://x/", {}, b"aaa")
    assert body == b"bbb"


def test_engine_with_no_rules_is_a_no_op():
    engine = MatchReplaceEngine()
    url, headers, body = engine.apply_request("h", "http://x/", {"A": "1"}, b"payload")
    assert (url, headers, body) == ("http://x/", {"A": "1"}, b"payload")


# --- Integracion real: ProxyServer con una regla de Match & Replace ---

class _ReflectAuthHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        body = f"auth-recibida: {auth}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def upstream_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ReflectAuthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _recv_all(sock: socket.socket, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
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


def test_proxy_injects_authorization_header_into_real_upstream_request(upstream_server):
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    scope_manager = ScopeManager(rules=[rule], allow_private_targets=True)
    ca = CertificateAuthority()
    interception = InterceptionController()
    match_replace = MatchReplaceEngine()
    match_replace.set_rules([
        _rule(target=MatchReplaceTarget.HEADER, match_pattern="^Authorization:.*$",
              replace_with="Authorization: Bearer inyectado-por-match-replace")
    ])

    port = _free_port()
    server = ProxyServer(
        scope_manager=scope_manager, interception=interception, certificate_authority=ca,
        on_transaction=lambda _r: None, host="127.0.0.1", port=port, match_replace=match_replace,
    )
    server.start()
    time.sleep(0.1)
    try:
        upstream_port = upstream_server.server_address[1]
        request = (
            f"GET http://127.0.0.1:{upstream_port}/ping HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{upstream_port}\r\n"
            f"Authorization: Bearer original-del-cliente\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect(("127.0.0.1", server.port))
            sock.sendall(request)
            raw = _recv_all(sock)
    finally:
        server.stop()

    assert b"auth-recibida: Bearer inyectado-por-match-replace" in raw
