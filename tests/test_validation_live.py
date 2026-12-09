"""Pruebas de la fase 2 del harness (core.validation.live): corre el
motor ACTIVO contra un servidor de laboratorio deliberadamente vulnerable
(sin Docker - el mismo patron que test_active_scanner_engine) y verifica
que la ValidationReport puntue bien los verdaderos positivos y respete las
guardas de falsos positivos. El helper de Docker se prueba solo en que no
rompa cuando el demonio no esta."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnforge.core.validation.corpus import CorpusError
from vulnforge.core.validation.docker_target import docker_available
from vulnforge.core.validation.live import (
    LiveProbe,
    LiveTarget,
    load_live_target,
    run_live_validation,
)

_BASELINE = "<html>5 resultados</html>"


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        path = parts.path

        if path == "/search":  # SQLi error-based
            q = qs.get("q", [""])[0]
            if "'" in q and "AND '1'='1" not in q and "AND '1'='2" not in q:
                body = ("Error: You have an error in your SQL syntax near '" + q + "'").encode()
                return self._respond(500, "text/plain", body)
            return self._respond(200, "text/html", _BASELINE.encode())

        if path == "/safe-search":  # constante -> sin SQLi
            return self._respond(200, "text/html", b"<html>constante</html>")

        if path == "/profile":  # XSS reflejado
            name = qs.get("name", [""])[0]
            return self._respond(200, "text/html", f"<html>Hola {name}</html>".encode())

        if path == "/safe-profile":  # escapado -> sin XSS
            name = qs.get("name", [""])[0]
            esc = name.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            return self._respond(200, "text/html", f"<html>Hola {esc}</html>".encode())

        self._respond(404, "text/plain", b"nope")

    def _respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


def _target(port: int) -> LiveTarget:
    return LiveTarget(
        name="lab", base_url=f"http://127.0.0.1:{port}",
        probes=[
            LiveProbe(id="sqli", path="/search?q=1", expected_rule_ids={"sqli-error-based"}),
            LiveProbe(id="xss", path="/profile?name=test", expected_rule_ids={"reflected-xss"}),
            LiveProbe(id="safe-sqli", path="/safe-search?q=1",
                      forbidden_rule_ids={"sqli-error-based", "sqli-boolean-based"}),
            LiveProbe(id="safe-xss", path="/safe-profile?name=test",
                      forbidden_rule_ids={"reflected-xss"}),
        ],
    )


def test_live_validation_scores_real_active_findings(lab_server):
    port = lab_server.server_address[1]
    report = run_live_validation(_target(port))
    assert report.failing_cases == []
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.per_rule["sqli-error-based"].tp == 1
    assert report.per_rule["reflected-xss"].tp == 1


def test_live_validation_detects_a_missed_expectation_as_fn(lab_server):
    # Si se ESPERA una regla que el endpoint seguro no produce, cuenta como
    # falso negativo (recall < 1): el harness lo nota, no lo esconde.
    port = lab_server.server_address[1]
    target = LiveTarget(
        name="lab", base_url=f"http://127.0.0.1:{port}",
        probes=[LiveProbe(id="safe", path="/safe-search?q=1", expected_rule_ids={"sqli-error-based"})],
    )
    report = run_live_validation(target)
    assert report.recall < 1.0
    assert report.per_rule["sqli-error-based"].fn == 1


# --- carga de objetivos desde JSON ------------------------------------

def test_load_live_target_parses_probes_and_overrides_base_url(tmp_path):
    data = {
        "name": "t", "base_url": "http://placeholder",
        "probes": [{"id": "p1", "path": "/x?q=1", "expected_rule_ids": ["sqli-error-based"]}],
    }
    f = tmp_path / "t.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    target = load_live_target(f, base_url_override="http://127.0.0.1:3000")
    assert target.base_url == "http://127.0.0.1:3000"
    assert target.probes[0].expected_rule_ids == {"sqli-error-based"}


def test_load_live_target_rejects_duplicate_probe_ids(tmp_path):
    data = {"name": "t", "base_url": "http://x", "probes": [
        {"id": "dup", "path": "/a"}, {"id": "dup", "path": "/b"},
    ]}
    f = tmp_path / "t.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CorpusError):
        load_live_target(f)


def test_juiceshop_template_is_loadable_and_has_empty_ground_truth():
    # La plantilla no debe inventar ground-truth: los expected quedan
    # vacios hasta verificarlos contra una instancia real.
    from pathlib import Path
    tpl = Path(__file__).resolve().parents[1] / "validation_corpus" / "live" / "juiceshop.json"
    target = load_live_target(tpl)
    assert target.probes
    assert all(not p.expected_rule_ids for p in target.probes)


def test_docker_available_returns_a_bool_without_raising():
    # No dependemos de Docker: la funcion debe responder True/False, nunca
    # explotar, este o no el demonio.
    assert isinstance(docker_available(), bool)
