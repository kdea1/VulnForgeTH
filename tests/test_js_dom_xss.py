"""Pruebas del analizador de flujos XSS basado en DOM (correlacion
fuente->sink) y de datos sensibles en web storage. Logica pura."""
from __future__ import annotations

from vulnforge.core.jsanalysis.js_dom_xss import check_js_dom_xss_flows

_HEADERS = {"Content-Type": "application/javascript"}


def _run(body: str):
    return check_js_dom_xss_flows("GET", "https://x.test/app.js", _HEADERS, body, 1)


def test_location_hash_into_inner_html_is_flagged():
    findings = _run("el.innerHTML = location.hash;")
    assert any(f.rule_id == "js-dom-xss-inner-html" for f in findings)
    assert all(f.confidence == "potential" for f in findings)
    assert all(f.engine == "js" for f in findings)


def test_referrer_into_eval_is_flagged_high():
    findings = _run("eval(document.referrer)")
    flow = next(f for f in findings if f.rule_id == "js-dom-xss-eval")
    assert flow.severity == "high"


def test_window_name_into_jquery_html_is_flagged_medium():
    findings = _run("$(sel).html(window.name)")
    flow = next(f for f in findings if f.rule_id == "js-dom-xss-jquery-html")
    assert flow.severity == "medium"


def test_sink_without_a_nearby_source_is_not_flagged():
    # innerHTML con un valor que no viene de ninguna fuente de taint:
    # eso lo cubre js_sinks (INFORMATIVE), no este modulo.
    assert _run("el.innerHTML = safeTemplate;") == []


def test_source_without_a_sink_is_not_flagged():
    assert _run("var current = location.hash;") == []


def test_source_and_sink_too_far_apart_are_not_correlated():
    body = "var x = location.hash;" + ("padding;" * 60) + "el.innerHTML = other;"
    assert _run(body) == []


def test_each_sink_type_is_reported_at_most_once():
    body = "a.innerHTML = location.hash; b.innerHTML = document.referrer; c.innerHTML = window.name;"
    findings = [f for f in _run(body) if f.rule_id == "js-dom-xss-inner-html"]
    assert len(findings) == 1


def test_token_in_local_storage_is_flagged():
    findings = _run('localStorage.setItem("auth_token", resp.token);')
    assert any(f.rule_id == "js-sensitive-data-in-web-storage" for f in findings)


def test_bracket_assignment_to_storage_is_flagged():
    findings = _run('sessionStorage["jwt"] = token;')
    assert any(f.rule_id == "js-sensitive-data-in-web-storage" for f in findings)


def test_benign_storage_key_is_not_flagged():
    assert _run('localStorage.setItem("theme", "dark");') == []


def test_non_js_transaction_is_ignored():
    assert check_js_dom_xss_flows(
        "GET", "https://x.test/page", {"Content-Type": "text/html"},
        "el.innerHTML = location.hash;", 1,
    ) == []


def test_insert_adjacent_html_with_search_is_flagged():
    findings = _run("node.insertAdjacentHTML('beforeend', location.search)")
    assert any(f.rule_id == "js-dom-xss-insert-adjacent-html" for f in findings)


def test_sink_and_source_in_separate_statements_are_not_correlated():
    # Bug real: la ventana fija de caracteres cruzaba el ';' y
    # correlacionaba un sink seguro con una fuente de la sentencia
    # SIGUIENTE. Ahora la busqueda se acota a la sentencia del sink.
    assert _run("el.innerHTML = safeTemplate; var u = location.hash;") == []


def test_bare_location_token_is_not_treated_as_a_source():
    # En apps modernas `location` suele ser una variable local (el
    # useLocation() de React Router), no window.location del DOM. Un
    # `location` a secas ya no cuenta como fuente de taint (antes daba un
    # falso positivo sistematico en bundles de React).
    assert _run("const location = useLocation(); el.innerHTML = location;") == []


def test_specific_location_access_is_still_a_source():
    # Pero el acceso ESPECIFICO si: location.hash sigue siendo fuente.
    findings = _run("const location = useLocation(); el.innerHTML = location.hash;")
    assert any(f.rule_id == "js-dom-xss-inner-html" for f in findings)


def test_storage_key_sensitive_substring_in_benign_word_is_not_flagged():
    # 'author' contiene 'auth', 'sessionCount' contiene 'session',
    # 'tokenizerConfig' contiene 'token' - pero NINGUNO es una clave
    # sensible. Antes el match por substring los marcaba a los tres.
    assert _run('localStorage.setItem("author", a);') == []
    assert _run('localStorage.setItem("sessionCount", n);') == []
    assert _run('localStorage.setItem("tokenizerConfig", c);') == []


def test_camelcase_credential_key_is_still_flagged():
    findings = _run('localStorage.setItem("accessToken", resp.token);')
    assert any(f.rule_id == "js-sensitive-data-in-web-storage" for f in findings)


def test_sensitive_key_is_found_even_after_a_benign_lookalike_key():
    # Si aparece primero una clave que SOLO parece sensible (author) y
    # despues una real (jwt), se reporta la real igual.
    body = 'localStorage.setItem("author", a); localStorage.setItem("jwt", t);'
    findings = _run(body)
    assert any(f.rule_id == "js-sensitive-data-in-web-storage" for f in findings)
