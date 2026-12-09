"""Prueba de integracion del IntruderEngine contra un servidor de
laboratorio real: cuenta de solicitudes por modo de ataque, respeto del
alcance, presupuesto maximo de solicitudes, y cancelacion inmediata.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.intruder.attack_generator import IntruderPosition
from vulnforge.core.intruder.engine import IntruderConfig, IntruderEngine
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.injection_points import InjectionPoint
from vulnforge.core.scope_manager import ScopeManager


class _EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        qs = parse_qs(urlsplit(self.path).query)
        value = qs.get("a", [""])[0]
        body = f"echo:{value}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules, allow_private_targets=True)


def _position(payloads):
    return IntruderPosition(
        injection_point=InjectionPoint(name="a", location="query", original_value="baseline"),
        payloads=payloads,
    )


def _run_and_collect(engine, method, url, positions, timeout=10.0):
    results = []
    finished = threading.Event()

    def on_result(result):
        results.append(result)

    def on_finished(_sent, _estimated):
        finished.set()

    engine.start(method, url, {}, "", positions, on_result, on_finished)
    finished.wait(timeout=timeout)
    return results


def test_sniper_sends_one_request_per_payload(lab_server):
    port = lab_server.server_address[1]
    engine = IntruderEngine(_scope_manager(), IntruderConfig(attack_mode="sniper"))
    results = _run_and_collect(
        engine, "GET", f"http://127.0.0.1:{port}/echo?a=baseline", [_position(["X", "Y", "Z"])]
    )
    assert len(results) == 3
    bodies_lengths = {r.response_length for r in results}
    assert bodies_lengths == {len("echo:X"), len("echo:Y"), len("echo:Z")}


def test_results_carry_correct_status_and_preview(lab_server):
    port = lab_server.server_address[1]
    engine = IntruderEngine(_scope_manager(), IntruderConfig(attack_mode="sniper"))
    results = _run_and_collect(engine, "GET", f"http://127.0.0.1:{port}/echo?a=baseline", [_position(["hola"])])
    assert len(results) == 1
    assert results[0].status_code == 200
    assert results[0].response_body_preview == "echo:hola"
    assert results[0].error == ""


def test_out_of_scope_target_is_never_contacted(lab_server):
    port = lab_server.server_address[1]
    engine = IntruderEngine(_scope_manager(allow=False), IntruderConfig(attack_mode="sniper"))
    results = _run_and_collect(engine, "GET", f"http://127.0.0.1:{port}/echo?a=baseline", [_position(["X"])])
    assert len(results) == 1
    assert results[0].status_code is None
    assert "alcance" in results[0].error.lower()


def test_max_total_requests_is_a_hard_cap(lab_server):
    port = lab_server.server_address[1]
    config = IntruderConfig(attack_mode="sniper", max_total_requests=2)
    engine = IntruderEngine(_scope_manager(), config)
    results = _run_and_collect(
        engine, "GET", f"http://127.0.0.1:{port}/echo?a=baseline", [_position(["X", "Y", "Z", "W"])]
    )
    assert len(results) == 2  # se pidieron 4, el limite duro es 2


def test_cluster_bomb_multiplies_positions(lab_server):
    port = lab_server.server_address[1]
    config = IntruderConfig(attack_mode="cluster_bomb", max_total_requests=100)
    engine = IntruderEngine(_scope_manager(), config)
    position_b = IntruderPosition(
        injection_point=InjectionPoint(name="b", location="query", original_value="base"),
        payloads=["1", "2"],
    )
    results = _run_and_collect(
        engine, "GET", f"http://127.0.0.1:{port}/echo?a=baseline&b=base", [_position(["X", "Y"]), position_b]
    )
    assert len(results) == 4  # 2 x 2


class _LoginBruteForceHandler(BaseHTTPRequestHandler):
    """Simula el caso clasico donde grep match es la UNICA senal util:
    mismo codigo 200 y un tamano de respuesta casi identico (la pagina
    trae contenido dinamico) tanto para un intento valido como invalido -
    solo el texto del cuerpo cambia."""

    def log_message(self, *_args):
        pass

    def do_GET(self):
        qs = parse_qs(urlsplit(self.path).query)
        password = qs.get("password", [""])[0]
        if password == "correcthorsebatterystaple":
            body = b"<html><!--2026-11-20--><body>Bienvenido, admin</body></html>"
        else:
            body = b"<html><!--2026-11-20--><body>Credenciales invalidas</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def login_bruteforce_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoginBruteForceHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def test_grep_match_finds_the_right_result_when_status_and_length_are_identical(login_bruteforce_server):
    port = login_bruteforce_server.server_address[1]
    config = IntruderConfig(attack_mode="sniper", grep_match_terms=("Bienvenido",))
    engine = IntruderEngine(_scope_manager(), config)
    position = IntruderPosition(
        injection_point=InjectionPoint(name="password", location="query", original_value="baseline"),
        payloads=["123456", "qwerty", "correcthorsebatterystaple", "letmein"],
    )
    results = _run_and_collect(engine, "GET", f"http://127.0.0.1:{port}/login?password=baseline", [position])

    assert len(results) == 4
    # Todas las respuestas tienen el mismo codigo y (casi) el mismo tamano -
    # sin grep match no habria forma de distinguir el intento correcto.
    assert len({r.status_code for r in results}) == 1
    matched = [r for r in results if r.grep_matched]
    assert len(matched) == 1
    assert matched[0].values["password"] == "correcthorsebatterystaple"


def test_grep_match_is_false_when_no_term_configured(login_bruteforce_server):
    port = login_bruteforce_server.server_address[1]
    engine = IntruderEngine(_scope_manager(), IntruderConfig(attack_mode="sniper"))
    position = IntruderPosition(
        injection_point=InjectionPoint(name="password", location="query", original_value="baseline"),
        payloads=["correcthorsebatterystaple"],
    )
    results = _run_and_collect(engine, "GET", f"http://127.0.0.1:{port}/login?password=baseline", [position])
    assert len(results) == 1
    assert results[0].grep_matched is False


def test_stop_cancels_pending_requests(lab_server):
    port = lab_server.server_address[1]
    config = IntruderConfig(attack_mode="sniper", concurrency=1, max_total_requests=200)
    engine = IntruderEngine(_scope_manager(), config)
    many_payloads = [str(i) for i in range(200)]

    results = []
    engine.start(
        "GET", f"http://127.0.0.1:{port}/echo?a=baseline", {}, "", [_position(many_payloads)],
        on_result=results.append,
    )
    time.sleep(0.1)
    engine.stop()
    sent_at_stop = len(results)
    time.sleep(0.3)
    # Tras detener, no deberian llegar muchos mas resultados nuevos.
    assert len(results) < 200
    assert not engine.is_running
