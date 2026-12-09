"""Pruebas del ScopeManager: la pieza de seguridad mas critica del motor.

Estas pruebas demuestran que:
- Sin reglas ALLOW, nada esta permitido (deny-by-default).
- Una regla ALLOW con comodin permite el host esperado.
- Una regla DENY tiene prioridad sobre un ALLOW mas amplio.
- Los objetivos privados/loopback se bloquean salvo modo laboratorio.
- El endpoint de metadata en la nube se bloquea siempre, incluso en modo laboratorio.
"""
from __future__ import annotations

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager, ScopeViolation


def _rule(pattern: str, rule_type: ScopeRuleType = ScopeRuleType.ALLOW, path_prefix: str = "") -> ScopeRule:
    return ScopeRule(host_pattern=pattern, rule_type=rule_type, path_prefix=path_prefix)


def test_deny_by_default_without_rules():
    manager = ScopeManager(rules=[])
    decision = manager.check("https://ejemplo-autorizado.test/api")
    assert decision.allowed is False


def test_allow_rule_with_wildcard():
    manager = ScopeManager(rules=[_rule("*.objetivo-autorizado.test")])
    decision = manager.check("https://app.objetivo-autorizado.test/login")
    assert decision.allowed is True


def test_allow_rule_does_not_match_other_host():
    manager = ScopeManager(rules=[_rule("objetivo-autorizado.test")])
    decision = manager.check("https://otro-sitio.test/")
    assert decision.allowed is False


def test_deny_rule_overrides_allow():
    manager = ScopeManager(
        rules=[
            _rule("*.objetivo-autorizado.test"),
            _rule("admin.objetivo-autorizado.test", ScopeRuleType.DENY),
        ]
    )
    decision = manager.check("https://admin.objetivo-autorizado.test/panel")
    assert decision.allowed is False

    decision_ok = manager.check("https://app.objetivo-autorizado.test/panel")
    assert decision_ok.allowed is True


def test_private_ip_blocked_by_default():
    manager = ScopeManager(rules=[_rule("127.0.0.1")], allow_private_targets=False)
    decision = manager.check("http://127.0.0.1:8080/")
    assert decision.allowed is False
    assert "privada" in decision.reason or "loopback" in decision.reason


def test_private_ip_allowed_in_lab_mode():
    manager = ScopeManager(rules=[_rule("127.0.0.1")], allow_private_targets=True)
    decision = manager.check("http://127.0.0.1:8080/")
    assert decision.allowed is True


def test_cloud_metadata_blocked_even_in_lab_mode():
    manager = ScopeManager(rules=[_rule("169.254.169.254")], allow_private_targets=True)
    decision = manager.check("http://169.254.169.254/latest/meta-data/")
    assert decision.allowed is False


def test_assert_allowed_raises_scope_violation():
    manager = ScopeManager(rules=[])
    try:
        manager.assert_allowed("https://sin-regla.test/")
    except ScopeViolation:
        pass
    else:
        raise AssertionError("Se esperaba ScopeViolation")


def test_path_prefix_restricts_allow_rule():
    manager = ScopeManager(rules=[_rule("objetivo-autorizado.test", path_prefix="/api/")])
    assert manager.check("https://objetivo-autorizado.test/api/users").allowed is True
    assert manager.check("https://objetivo-autorizado.test/admin").allowed is False
