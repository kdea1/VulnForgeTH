"""Pruebas de la deteccion de archivos sensibles expuestos
(core.exposure.sensitive_files), con httpx.MockTransport (mismo patron
que core.integrations.tickets): nunca toca la red real. Incluye el
caso critico de falso positivo: una app tipo SPA que responde 200 con
el MISMO contenido para cualquier ruta (fallback a index.html).
"""
from __future__ import annotations

import httpx

from vulnforge.core.exposure.sensitive_files import check_sensitive_files
from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scope_manager import ScopeManager


def _scope_manager(allow: bool = True) -> ScopeManager:
    rules = [ScopeRule(host_pattern="objetivo.test", rule_type=ScopeRuleType.ALLOW)] if allow else []
    return ScopeManager(rules=rules)


def test_out_of_scope_url_returns_no_findings_and_never_contacted():
    contacted = []

    def handler(request: httpx.Request) -> httpx.Response:
        contacted.append(str(request.url))
        return httpx.Response(200, content=b"no deberia llegar aca")

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://otro-host.test", _scope_manager(allow=False), transport=transport)
    assert findings == []
    assert contacted == []


def test_detects_exposed_git_config(transport_factory=None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/config":
            return httpx.Response(200, content=b"[core]\n\trepositoryformatversion = 0\n")
        return httpx.Response(404, content=b"not found")

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    rule_ids = {f.rule_id for f in findings}
    assert "sensitive-file-exposed-git-config" in rule_ids
    finding = next(f for f in findings if f.rule_id == "sensitive-file-exposed-git-config")
    assert finding.severity == "critical"
    assert finding.confidence == "high_confidence"


def test_detects_exposed_env_file_without_requiring_a_specific_fingerprint():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(200, content=b"APP_SECRET=supersecreto\nDB_PASSWORD=hunter2\n")
        return httpx.Response(404, content=b"not found")

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    assert any(f.rule_id == "sensitive-file-exposed-env" for f in findings)


def test_detects_exposed_private_ssh_key():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/id_rsa":
            return httpx.Response(200, content=b"-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----")
        return httpx.Response(404, content=b"not found")

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    assert any(f.rule_id == "sensitive-file-exposed-id_rsa" for f in findings)


def test_no_false_positive_when_file_not_present_returns_404():
    transport = httpx.MockTransport(lambda req: httpx.Response(404, content=b"not found"))
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    assert findings == []


def test_no_false_positive_against_spa_catch_all_fallback():
    """El caso critico: una SPA que responde 200 con el MISMO index.html
    para CUALQUIER ruta (incluida la de control, que nunca existe de
    verdad) - sin el chequeo de control, esto generaria 10 falsos
    positivos de una sola vez."""
    spa_body = b"<html><body><div id='app'></div></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=spa_body)

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    assert findings == []


def test_fingerprint_mismatch_is_not_reported_even_with_200():
    """Un WAF que devuelve 200 con una pagina de error generica para
    /.git/config (no 404) tampoco deberia reportarse, porque el
    contenido no tiene la huella esperada de un .git/config real."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/config":
            return httpx.Response(200, content=b"<html>pagina de error generica del WAF</html>")
        return httpx.Response(404, content=b"not found")

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    assert not any(f.rule_id == "sensitive-file-exposed-git-config" for f in findings)


def test_network_error_on_a_candidate_is_skipped_without_crashing():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/config":
            raise httpx.ConnectError("boom", request=request)
        return httpx.Response(404, content=b"not found")

    transport = httpx.MockTransport(handler)
    findings = check_sensitive_files("http://objetivo.test", _scope_manager(), transport=transport)
    assert findings == []
