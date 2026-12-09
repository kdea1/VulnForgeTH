"""Pruebas de core.scanner.business_logic contra un servidor de
laboratorio real: uno que acepta precios/cantidades manipulados sin
validarlos (vulnerable) y uno que rechaza todo lo que no sea el precio
de catalogo (seguro)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.business_logic import probe_business_logic_tampering
from vulnforge.core.scope_manager import ScopeManager


class _TrustsClientHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        # Vulnerable: acepta cualquier precio/cantidad que mande el cliente.
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = b"{\"ok\": true}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ValidatesHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        data = json.loads(raw)
        price = data.get("items", [{}])[0].get("price")
        qty = data.get("items", [{}])[0].get("qty")
        total = data.get("total")
        if price != 50 or qty is None or qty < 1 or total != 100:
            body = b"{\"error\": \"invalid price or quantity\"}"
            self.send_response(400)
        else:
            body = b"{\"ok\": true}"
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _RejectsInBodyHandler(BaseHTTPRequestHandler):
    """Valida como corresponde, pero contesta SIEMPRE 200 y pone el
    resultado en el cuerpo (`success: true/false`) - el anti-patron que
    un chequeo que solo mira el codigo de estado tomaria como
    aceptacion. La solicitud original (price=50) pasa; las manipuladas
    se rechazan en el cuerpo."""

    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        data = json.loads(raw)
        price = data.get("items", [{}])[0].get("price")
        qty = data.get("items", [{}])[0].get("qty")
        total = data.get("total")
        if price != 50 or qty is None or qty < 1 or total != 100:
            body = b"{\"success\": false, \"error\": \"precio invalido\"}"
        else:
            body = b"{\"success\": true}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ValidatesWithErrorBoolHandler(BaseHTTPRequestHandler):
    """Valida, contesta SIEMPRE 200, y usa `{"error": false}` para exito
    (una convencion de EXITO muy comun) y `{"error": true}` para rechazo.
    - La solicitud original (price=50) -> {"error": false}: NO es rechazo.
    - Las manipuladas -> {"error": true}: SI es rechazo.
    Antes fallaba de dos formas: (a) `"error": false` se tomaba como
    marcador de rechazo, y (b) como ese marcador aparecia en la linea
    base, el interruptor global apagaba la deteccion para todo y las
    manipuladas se reportaban como ACEPTADAS. El diff por-respuesta +
    excluir false/0 lo arregla."""

    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        data = json.loads(raw)
        price = data.get("items", [{}])[0].get("price")
        qty = data.get("items", [{}])[0].get("qty")
        total = data.get("total")
        ok = price == 50 and qty is not None and qty >= 1 and total == 100
        body = b'{"error": false}' if ok else b'{"error": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _AlwaysFailsHandler(BaseHTTPRequestHandler):
    """Contesta siempre 401 - como si la sesion ya hubiera vencido: ni
    la solicitud original pasa."""

    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.send_response(401)
        self.send_header("Content-Length", "0")
        self.end_headers()


def _start(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


@pytest.fixture
def trusting_server():
    server = _start(_TrustsClientHandler)
    yield server
    server.shutdown()


@pytest.fixture
def validating_server():
    server = _start(_ValidatesHandler)
    yield server
    server.shutdown()


@pytest.fixture
def rejects_in_body_server():
    server = _start(_RejectsInBodyHandler)
    yield server
    server.shutdown()


@pytest.fixture
def error_bool_server():
    server = _start(_ValidatesWithErrorBoolHandler)
    yield server
    server.shutdown()


@pytest.fixture
def always_fails_server():
    server = _start(_AlwaysFailsHandler)
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


_BODY = json.dumps({"items": [{"name": "widget", "price": 50, "qty": 2}], "total": 100})
_HEADERS = {"Content-Type": "application/json"}


def test_detects_accepted_tampering_on_vulnerable_server(trusting_server):
    port = trusting_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout", _HEADERS, _BODY,
    )
    assert result.ran is True
    assert result.candidates_found > 0
    assert len(result.suspected_issues) > 0
    assert all(a.accepted for a in result.suspected_issues)


def test_no_false_positive_when_server_validates(validating_server):
    port = validating_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout", _HEADERS, _BODY,
    )
    assert result.ran is True
    assert result.suspected_issues == []


def test_no_recognizable_field_does_not_tamper(trusting_server):
    port = trusting_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/notes",
        _HEADERS, json.dumps({"title": "hola", "body": "mundo"}),
    )
    assert result.ran is True
    assert result.candidates_found == 0
    assert result.attempts == []


def test_non_json_non_form_body_does_not_run(trusting_server):
    port = trusting_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout",
        {"Content-Type": "application/xml"}, "<price>50</price>",
    )
    assert result.ran is False


def test_out_of_scope_url_does_not_run():
    scope = ScopeManager(rules=[ScopeRule(host_pattern="otro-host.test", rule_type=ScopeRuleType.ALLOW)])
    result = probe_business_logic_tampering(scope, "POST", "http://127.0.0.1:9/cart", _HEADERS, _BODY)
    assert result.ran is False


def test_dotted_json_key_does_not_crash_the_probe(trusting_server):
    # Bug real: una clave JSON con un "." literal (comun en APIs que
    # aplanan objetos) coincidia con el separador de nivel que usa
    # _set_by_path internamente y tumbaba toda la prueba con un
    # KeyError sin capturar. Ahora ese candidato se descarta en vez de
    # crashear, y el resto de los campos reconocibles se sigue probando.
    port = trusting_server.server_address[1]
    body = json.dumps({"shipping.total": 20, "items": [{"name": "widget", "price": 50, "qty": 2}]})
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout", _HEADERS, body,
    )
    assert result.ran is True
    # El campo "price" (sin punto en la clave) se sigue probando y, contra
    # el servidor que confia en el cliente, se sigue detectando.
    assert any(a.field_path == "items[0].price" for a in result.attempts)


def test_2xx_with_error_in_body_is_not_counted_as_accepted(rejects_in_body_server):
    # El servidor contesta 200 siempre pero rechaza en el cuerpo: NO
    # debe reportarse como manipulacion aceptada.
    port = rejects_in_body_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout", _HEADERS, _BODY,
    )
    assert result.ran is True
    assert result.suspected_issues == []
    assert any(a.rejected_in_body for a in result.attempts)


def test_error_false_in_baseline_does_not_disable_rejection_detection(error_bool_server):
    # Regresion doble: (1) `{"error": false}` es convencion de EXITO, no
    # un rechazo; (2) aunque apareciera en la linea base, NO debe apagar
    # la deteccion para las manipuladas (antes un marcador en la base
    # servia de interruptor global y las manipuladas rechazadas se
    # reportaban como aceptadas). Aca el servidor valida de verdad: no
    # debe haber ningun 'aceptado'.
    port = error_bool_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout", _HEADERS, _BODY,
    )
    assert result.ran is True
    assert result.suspected_issues == []
    assert any(a.rejected_in_body for a in result.attempts)


def test_baseline_failing_makes_the_probe_inconclusive(always_fails_server):
    # Si la solicitud ORIGINAL ya no pasa (401), no se puede distinguir
    # validacion de sesion vencida: la prueba queda inconclusa en vez de
    # afirmar que "el servidor rechazo todo".
    port = always_fails_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout", _HEADERS, _BODY,
    )
    assert result.ran is False
    assert result.baseline_status == 401
    assert result.suspected_issues == []


def test_form_urlencoded_price_is_detected_and_tampered(trusting_server):
    # Antes los cuerpos form-urlencoded (valores siempre string) no
    # generaban ningun candidato. Ahora si.
    port = trusting_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout",
        {"Content-Type": "application/x-www-form-urlencoded"}, "item=widget&price=50&qty=2",
    )
    assert result.ran is True
    assert result.candidates_found > 0
    assert any(a.field_path == "price" for a in result.attempts)


def test_fractional_quantity_variant_is_tried_on_integer_quantities(trusting_server):
    port = trusting_server.server_address[1]
    result = probe_business_logic_tampering(
        _scope_manager(), "POST", f"http://127.0.0.1:{port}/cart/checkout",
        _HEADERS, json.dumps({"items": [{"price": 50, "qty": 2}]}),
    )
    qty_attempts = {a.tampered_value for a in result.attempts if a.category == "cantidad"}
    assert "0.5" in qty_attempts
