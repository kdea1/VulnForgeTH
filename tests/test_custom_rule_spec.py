"""Pruebas de validacion de reglas personalizadas (sin ejecucion de
codigo: solo se valida un esquema de datos fijo)."""
from __future__ import annotations

import pytest

from vulnforge.core.extensions.rule_spec import CustomRuleError, validate_custom_rule_data


def _base(**overrides):
    data = {
        "name": "Falta X-Custom-Header",
        "match_type": "header_missing",
        "match_target": "X-Custom-Header",
    }
    data.update(overrides)
    return data


def test_valid_header_missing_rule():
    spec = validate_custom_rule_data(_base())
    assert spec.name == "Falta X-Custom-Header"
    assert spec.match_type == "header_missing"
    assert spec.enabled is True  # valor por defecto


def test_rejects_missing_name():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data(_base(name=""))


def test_rejects_invalid_match_type():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data(_base(match_type="ejecutar_shell"))


def test_rejects_header_rule_without_target():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "header_present", "match_target": ""})


def test_rejects_regex_rule_without_pattern():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "body_regex", "pattern": ""})


def test_rejects_invalid_regex_pattern():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "body_regex", "pattern": "(sin cerrar"})


def test_accepts_valid_body_regex_rule():
    spec = validate_custom_rule_data(
        {"name": "Posible stack trace propia", "match_type": "body_regex", "pattern": r"MiFramework::Error"}
    )
    assert spec.pattern == r"MiFramework::Error"


def test_rejects_invalid_severity():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data(_base(severity="catastrofico"))


def test_rejects_invalid_confidence():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data(_base(confidence="totalmente_seguro"))


def test_rejects_non_dict_input():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data(["no", "es", "un", "dict"])


def test_defaults_are_reasonable():
    spec = validate_custom_rule_data(_base())
    assert spec.category == "custom"
    assert spec.severity == "informational"
    assert spec.confidence == "potential"


def test_accepts_valid_request_header_missing_rule():
    spec = validate_custom_rule_data(
        {"name": "Sin API-Key", "match_type": "request_header_missing", "match_target": "X-Api-Key"}
    )
    assert spec.match_type == "request_header_missing"


def test_rejects_request_header_rule_without_target():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "request_header_present", "match_target": ""})


def test_accepts_valid_request_body_regex_rule():
    spec = validate_custom_rule_data(
        {"name": "debug_mode en body", "match_type": "request_body_regex", "pattern": r'"debug_mode":\s*true'}
    )
    assert spec.match_type == "request_body_regex"


def test_rejects_request_body_regex_without_pattern():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "request_body_regex", "pattern": ""})


def test_accepts_valid_status_code_equals_rule():
    spec = validate_custom_rule_data(
        {"name": "403 inesperado", "match_type": "status_code_equals", "match_target": "403"}
    )
    assert spec.match_target == "403"


def test_rejects_status_code_equals_with_non_numeric_target():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "status_code_equals", "match_target": "abc"})


def test_rejects_status_code_equals_without_target():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "status_code_equals", "match_target": ""})


def test_accepts_valid_method_equals_rule():
    spec = validate_custom_rule_data(
        {"name": "Metodo DELETE", "match_type": "method_equals", "match_target": "DELETE"}
    )
    assert spec.match_target == "DELETE"


def test_rejects_method_equals_without_target():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "method_equals", "match_target": ""})


def test_accepts_valid_url_regex_rule():
    spec = validate_custom_rule_data(
        {"name": "Endpoint interno", "match_type": "url_regex", "pattern": r"/internal/[a-z]+"}
    )
    assert spec.pattern == r"/internal/[a-z]+"


def test_rejects_url_regex_without_pattern():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "url_regex", "pattern": ""})


def test_rejects_url_regex_with_invalid_pattern():
    with pytest.raises(CustomRuleError):
        validate_custom_rule_data({"name": "x", "match_type": "url_regex", "pattern": "(sin cerrar"})
