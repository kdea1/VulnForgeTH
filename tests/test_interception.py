"""Pruebas del InterceptionController: reglas y cola pausar/forward/drop."""
from __future__ import annotations

import threading
import time

from vulnforge.core.models import InterceptRuleAction, ProxyInterceptRule
from vulnforge.core.proxy.interception import InterceptionController, rule_matches


def _rule(pattern="*", action=InterceptRuleAction.IGNORE, path_prefix="", method="*", enabled=True):
    return ProxyInterceptRule(
        host_pattern=pattern, action=action, path_prefix=path_prefix, method=method, enabled=enabled
    )


def test_rule_matches_host_wildcard():
    rule = _rule(pattern="*.objetivo.test")
    assert rule_matches(rule, "GET", "app.objetivo.test", "/") is True
    assert rule_matches(rule, "GET", "otro.test", "/") is False


def test_rule_matches_respects_disabled():
    rule = _rule(pattern="*", enabled=False)
    assert rule_matches(rule, "GET", "x.test", "/") is False


def test_should_intercept_master_toggle_without_rules():
    controller = InterceptionController()
    controller.set_master_enabled(True)
    assert controller.should_intercept("GET", "cualquier.test", "/") is True
    controller.set_master_enabled(False)
    assert controller.should_intercept("GET", "cualquier.test", "/") is False


def test_ignore_rule_overrides_master_toggle():
    controller = InterceptionController()
    controller.set_master_enabled(True)
    controller.set_rules([_rule(pattern="*.css", action=InterceptRuleAction.IGNORE)])
    assert controller.should_intercept("GET", "static.css", "/style.css") is False
    assert controller.should_intercept("GET", "app.test", "/login") is True


def test_intercept_rule_works_even_with_master_off():
    controller = InterceptionController()
    controller.set_master_enabled(False)
    controller.set_rules([_rule(pattern="admin.test", action=InterceptRuleAction.INTERCEPT)])
    assert controller.should_intercept("GET", "admin.test", "/panel") is True
    assert controller.should_intercept("GET", "otro.test", "/panel") is False


def test_maybe_intercept_blocks_until_resolved_as_forward():
    controller = InterceptionController()
    controller.set_master_enabled(True)

    result_holder = {}

    def worker():
        exchange = controller.maybe_intercept(
            "GET", "https://objetivo.test/x", "objetivo.test", "/x", {"A": "1"}, b"body"
        )
        result_holder["exchange"] = exchange

    thread = threading.Thread(target=worker)
    thread.start()

    # Esperar a que la solicitud aparezca como pendiente.
    for _ in range(50):
        if controller.list_pending():
            break
        time.sleep(0.02)
    pending = controller.list_pending()
    assert len(pending) == 1
    assert pending[0].url == "https://objetivo.test/x"

    resolved = controller.resolve(pending[0].id, "forward", edited_body=b"editado")
    assert resolved is True
    thread.join(timeout=2)

    exchange = result_holder["exchange"]
    assert exchange.action == "forward"
    assert exchange.edited_body == b"editado"
    assert controller.list_pending() == []


def test_maybe_intercept_returns_none_when_not_matching():
    controller = InterceptionController()
    controller.set_master_enabled(False)
    result = controller.maybe_intercept("GET", "https://x.test/", "x.test", "/", {}, b"")
    assert result is None


def test_release_all_drops_pending():
    controller = InterceptionController()
    controller.set_master_enabled(True)
    results = []

    def worker():
        exchange = controller.maybe_intercept("GET", "https://x.test/", "x.test", "/", {}, b"")
        results.append(exchange)

    thread = threading.Thread(target=worker)
    thread.start()
    for _ in range(50):
        if controller.list_pending():
            break
        time.sleep(0.02)

    controller.release_all("drop")
    thread.join(timeout=2)
    assert results[0].action == "drop"


# --- Interceptacion de RESPUESTAS (independiente de la de solicitudes) ----
def test_response_interception_has_its_own_master_toggle():
    controller = InterceptionController()
    controller.set_master_enabled(False)  # solicitudes: apagado
    controller.set_master_enabled_response(True)  # respuestas: encendido

    assert controller.should_intercept("GET", "x.test", "/") is False
    assert controller.should_intercept_response("GET", "x.test", "/") is True


def test_ignore_rule_also_applies_to_response_stage():
    controller = InterceptionController()
    controller.set_master_enabled_response(True)
    controller.set_rules([_rule(pattern="*.css", action=InterceptRuleAction.IGNORE)])
    assert controller.should_intercept_response("GET", "static.css", "/style.css") is False
    assert controller.should_intercept_response("GET", "app.test", "/login") is True


def test_maybe_intercept_response_blocks_until_resolved_with_edited_status():
    controller = InterceptionController()
    controller.set_master_enabled_response(True)
    result_holder = {}

    def worker():
        exchange = controller.maybe_intercept_response(
            "GET", "https://objetivo.test/x", "objetivo.test", "/x", 200, {"A": "1"}, b"body"
        )
        result_holder["exchange"] = exchange

    thread = threading.Thread(target=worker)
    thread.start()
    for _ in range(50):
        if controller.list_pending():
            break
        time.sleep(0.02)

    pending = controller.list_pending()
    assert len(pending) == 1
    assert pending[0].stage == "response"
    assert pending[0].status_code == 200

    controller.resolve(pending[0].id, "forward", edited_status_code=403, edited_body=b"bloqueado")
    thread.join(timeout=2)

    exchange = result_holder["exchange"]
    assert exchange.action == "forward"
    assert exchange.edited_status_code == 403
    assert exchange.edited_body == b"bloqueado"


def test_maybe_intercept_response_returns_none_when_not_matching():
    controller = InterceptionController()
    controller.set_master_enabled_response(False)
    result = controller.maybe_intercept_response("GET", "https://x.test/", "x.test", "/", 200, {}, b"")
    assert result is None


def test_request_and_response_stages_are_independent():
    controller = InterceptionController()
    controller.set_master_enabled(True)
    controller.set_master_enabled_response(False)

    request_results = []
    response_results = []

    def send_request():
        request_results.append(
            controller.maybe_intercept("GET", "https://x.test/", "x.test", "/", {}, b"")
        )

    thread = threading.Thread(target=send_request)
    thread.start()
    for _ in range(50):
        if controller.list_pending():
            break
        time.sleep(0.02)

    pending = controller.list_pending()
    assert len(pending) == 1
    assert pending[0].stage == "request"

    controller.resolve(pending[0].id, "forward")
    thread.join(timeout=2)

    # Con master_enabled_response en False, una respuesta no se pausa.
    response_exchange = controller.maybe_intercept_response(
        "GET", "https://x.test/", "x.test", "/", 200, {}, b""
    )
    assert response_exchange is None
