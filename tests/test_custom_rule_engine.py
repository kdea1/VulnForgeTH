"""Pruebas del motor que ejecuta reglas personalizadas sobre una
transaccion ya registrada (logica pura, sin red)."""
from __future__ import annotations

from vulnforge.core.extensions.engine import run_custom_rules
from vulnforge.core.extensions.rule_spec import validate_custom_rule_data
from vulnforge.core.scanner.finding import PassiveExchange


def _exchange(
    response_headers=None, response_body="", request_headers=None, request_body="",
    method="GET", url="https://x.test/", status_code=200,
):
    return PassiveExchange(
        transaction_id=1, method=method, url=url,
        request_headers=request_headers or {}, response_headers=response_headers or {},
        response_body=response_body, status_code=status_code, request_body=request_body,
    )


def test_header_missing_rule_fires_when_absent():
    rule = validate_custom_rule_data(
        {"name": "Falta X-Interno", "match_type": "header_missing", "match_target": "X-Interno"}
    )
    findings = run_custom_rules(_exchange(response_headers={}), [rule])
    assert len(findings) == 1
    assert findings[0].rule_id == "custom:Falta X-Interno"
    assert findings[0].engine == "custom"


def test_header_missing_rule_does_not_fire_when_present():
    rule = validate_custom_rule_data(
        {"name": "Falta X-Interno", "match_type": "header_missing", "match_target": "X-Interno"}
    )
    findings = run_custom_rules(_exchange(response_headers={"X-Interno": "1"}), [rule])
    assert findings == []


def test_header_present_rule_fires_when_present():
    rule = validate_custom_rule_data(
        {"name": "Expone version interna", "match_type": "header_present", "match_target": "X-Build-Version"}
    )
    findings = run_custom_rules(_exchange(response_headers={"X-Build-Version": "1.2.3"}), [rule])
    assert len(findings) == 1
    assert "1.2.3" in findings[0].evidence


def test_header_regex_rule_matches_value():
    rule = validate_custom_rule_data(
        {
            "name": "Servidor interno expuesto",
            "match_type": "header_regex",
            "match_target": "Server",
            "pattern": r"InternalAppServer/\d+",
        }
    )
    findings = run_custom_rules(_exchange(response_headers={"Server": "InternalAppServer/9"}), [rule])
    assert len(findings) == 1

    no_match = run_custom_rules(_exchange(response_headers={"Server": "nginx"}), [rule])
    assert no_match == []


def test_body_regex_rule_matches_body_content():
    rule = validate_custom_rule_data(
        {"name": "Traza propietaria", "match_type": "body_regex", "pattern": r"MiFramework::Error"}
    )
    findings = run_custom_rules(_exchange(response_body="algo fallo: MiFramework::Error en linea 10"), [rule])
    assert len(findings) == 1
    assert "MiFramework::Error" in findings[0].evidence

    no_match = run_custom_rules(_exchange(response_body="todo bien"), [rule])
    assert no_match == []


def test_disabled_rule_never_fires():
    rule = validate_custom_rule_data(
        {
            "name": "Deshabilitada", "match_type": "header_missing", "match_target": "X-Interno",
            "enabled": False,
        }
    )
    findings = run_custom_rules(_exchange(response_headers={}), [rule])
    assert findings == []


def test_multiple_rules_can_each_produce_findings():
    rule1 = validate_custom_rule_data(
        {"name": "r1", "match_type": "header_missing", "match_target": "X-A"}
    )
    rule2 = validate_custom_rule_data(
        {"name": "r2", "match_type": "header_missing", "match_target": "X-B"}
    )
    findings = run_custom_rules(_exchange(response_headers={}), [rule1, rule2])
    assert len(findings) == 2


def test_request_header_missing_rule_fires_on_the_request_side():
    rule = validate_custom_rule_data(
        {"name": "Sin API-Key", "match_type": "request_header_missing", "match_target": "X-Api-Key"}
    )
    findings = run_custom_rules(_exchange(request_headers={}), [rule])
    assert len(findings) == 1
    assert "solicitud" in findings[0].evidence.lower()

    no_match = run_custom_rules(_exchange(request_headers={"X-Api-Key": "abc"}), [rule])
    assert no_match == []


def test_request_header_present_rule_fires_on_the_request_side():
    rule = validate_custom_rule_data(
        {"name": "Header de debug", "match_type": "request_header_present", "match_target": "X-Debug"}
    )
    findings = run_custom_rules(_exchange(request_headers={"X-Debug": "1"}), [rule])
    assert len(findings) == 1


def test_request_header_regex_rule_matches_value():
    rule = validate_custom_rule_data(
        {
            "name": "Token interno en header", "match_type": "request_header_regex",
            "match_target": "X-Internal-Token", "pattern": r"^int_[a-f0-9]{8}$",
        }
    )
    findings = run_custom_rules(_exchange(request_headers={"X-Internal-Token": "int_deadbeef"}), [rule])
    assert len(findings) == 1

    no_match = run_custom_rules(_exchange(request_headers={"X-Internal-Token": "otro"}), [rule])
    assert no_match == []


def test_request_body_regex_rule_matches_request_body_content():
    rule = validate_custom_rule_data(
        {"name": "Campo interno en el body", "match_type": "request_body_regex", "pattern": r'"debug_mode":\s*true'}
    )
    findings = run_custom_rules(_exchange(request_body='{"debug_mode": true}'), [rule])
    assert len(findings) == 1

    no_match = run_custom_rules(_exchange(request_body='{"debug_mode": false}'), [rule])
    assert no_match == []


def test_status_code_equals_rule_fires_on_exact_match_only():
    rule = validate_custom_rule_data(
        {"name": "403 inesperado", "match_type": "status_code_equals", "match_target": "403"}
    )
    findings = run_custom_rules(_exchange(status_code=403), [rule])
    assert len(findings) == 1

    no_match = run_custom_rules(_exchange(status_code=404), [rule])
    assert no_match == []


def test_method_equals_rule_is_case_insensitive():
    rule = validate_custom_rule_data(
        {"name": "Metodo DELETE", "match_type": "method_equals", "match_target": "delete"}
    )
    findings = run_custom_rules(_exchange(method="DELETE"), [rule])
    assert len(findings) == 1

    no_match = run_custom_rules(_exchange(method="GET"), [rule])
    assert no_match == []


def test_url_regex_rule_matches_full_url():
    rule = validate_custom_rule_data(
        {"name": "Endpoint interno", "match_type": "url_regex", "pattern": r"/internal/[a-z]+"}
    )
    findings = run_custom_rules(_exchange(url="https://x.test/internal/debug"), [rule])
    assert len(findings) == 1

    no_match = run_custom_rules(_exchange(url="https://x.test/public/ping"), [rule])
    assert no_match == []


def test_compound_scenario_combining_method_and_status_in_two_rules():
    # El SDK no tiene condiciones compuestas (AND) en una sola regla,
    # pero dos reglas sobre la misma transaccion SI pueden combinarse
    # para notar un patron (ej. "DELETE que responde 200").
    rule_method = validate_custom_rule_data(
        {"name": "Metodo DELETE", "match_type": "method_equals", "match_target": "DELETE"}
    )
    rule_status = validate_custom_rule_data(
        {"name": "200 en DELETE", "match_type": "status_code_equals", "match_target": "200"}
    )
    findings = run_custom_rules(_exchange(method="DELETE", status_code=200), [rule_method, rule_status])
    assert len(findings) == 2
