"""Fase 2 del harness: validacion contra OBJETIVOS VIVOS (una app
vulnerable real corriendo, tipicamente en Docker - Juice Shop, DVWA,
VAmPI - o cualquier base_url accesible).

A diferencia del corpus offline (transacciones grabadas + motor pasivo),
aca se corre el MOTOR ACTIVO contra endpoints reales: enviа payloads de
verdad y se verifica que la deteccion dispare el rule_id esperado, y que
los endpoints 'seguros' NO disparen nada (guardas de falsos positivos).

Reusa exactamente las mismas metricas que la fuente offline
(`score_case` / `aggregate` de runner.py): una `ValidationReport`
identica, mida lo que mida la fuente. Eso era el objetivo de disenar la
fuente de casos y el motor como ejes separados desde el principio.

No orquesta Docker por si mismo: recibe un base_url ya accesible (lo
levanta el usuario, o el helper opcional `docker_target.py` cuando el
demonio esta corriendo). Asi el harness es portable y los tests pueden
ejercitarlo contra un servidor de laboratorio local, sin depender de
Docker."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.active.engine import ActiveScanConfig, ActiveScanEngine
from vulnforge.core.scope_manager import ScopeManager
from vulnforge.core.validation.corpus import CorpusError
from vulnforge.core.validation.runner import CaseResult, ValidationReport, aggregate, score_case


@dataclass
class LiveProbe:
    """Una solicitud concreta contra el objetivo vivo mas su ground-truth.
    `path` incluye el query string (ej. '/rest/products/search?q=test')."""
    id: str
    path: str
    method: str = "GET"
    body: str = ""
    description: str = ""
    expected_rule_ids: set[str] = field(default_factory=set)
    forbidden_rule_ids: set[str] = field(default_factory=set)


@dataclass
class LiveTarget:
    name: str
    base_url: str
    probes: list[LiveProbe] = field(default_factory=list)


def _default_scope(base_url: str) -> ScopeManager:
    host = urlsplit(base_url).hostname or ""
    return ScopeManager(
        rules=[ScopeRule(host_pattern=host, rule_type=ScopeRuleType.ALLOW)],
        allow_private_targets=True,  # los objetivos vivos suelen ser localhost/privados (Docker)
    )


def _fetch_baseline(client: httpx.Client, method: str, url: str, body: str) -> tuple[int | None, str]:
    try:
        resp = client.request(method, url, content=body.encode("utf-8") if body else None)
        return resp.status_code, resp.text
    except httpx.HTTPError:
        return None, ""


def run_live_validation(
    target: LiveTarget,
    scope_manager: ScopeManager | None = None,
    config: ActiveScanConfig | None = None,
    strict: bool = False,
    ignore: frozenset[str] = frozenset(),
    timeout_seconds: float = 15.0,
) -> ValidationReport:
    """Corre el motor activo contra cada probe del objetivo y puntua el
    resultado con las mismas metricas que la fuente offline."""
    scope = scope_manager or _default_scope(target.base_url)
    engine = ActiveScanEngine(scope, config)
    base = target.base_url.rstrip("/")

    results: list[CaseResult] = []
    with httpx.Client(follow_redirects=False, timeout=timeout_seconds, verify=False) as client:
        for probe in target.probes:
            url = base + probe.path if probe.path.startswith("/") else f"{base}/{probe.path}"
            baseline_status, baseline_body = _fetch_baseline(client, probe.method, url, probe.body)
            findings = engine.scan_exchange(
                transaction_id=None, method=probe.method, url=url,
                request_headers={}, request_body=probe.body,
                baseline_status=baseline_status, baseline_response_body=baseline_body,
            )
            actual = {f.rule_id for f in findings}
            results.append(score_case(
                probe.id, "active", probe.expected_rule_ids, actual,
                probe.forbidden_rule_ids, strict, ignore,
            ))
    return aggregate(results)


def load_live_target(path: str | Path, base_url_override: str | None = None) -> LiveTarget:
    """Carga un objetivo vivo desde JSON: {name, base_url, probes:[...]}.
    `base_url_override` reemplaza el base_url del archivo (util para
    inyectar el host/puerto real del contenedor en tiempo de corrida)."""
    file = Path(path)
    if not file.is_file():
        raise CorpusError(f"No existe el objetivo: {file}")
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CorpusError(f"{file}: JSON invalido ({exc})") from exc
    if not isinstance(data, dict) or not data.get("name") or not (base_url_override or data.get("base_url")):
        raise CorpusError(f"{file}: faltan 'name' y/o 'base_url'")

    probes: list[LiveProbe] = []
    seen: set[str] = set()
    for entry in data.get("probes", []):
        if not entry.get("id") or not entry.get("path"):
            raise CorpusError(f"{file}: cada probe necesita 'id' y 'path'")
        if entry["id"] in seen:
            raise CorpusError(f"{file}: id de probe duplicado '{entry['id']}'")
        seen.add(entry["id"])
        probes.append(LiveProbe(
            id=str(entry["id"]), path=str(entry["path"]), method=str(entry.get("method", "GET")),
            body=str(entry.get("body", "")), description=str(entry.get("description", "")),
            expected_rule_ids=set(entry.get("expected_rule_ids", [])),
            forbidden_rule_ids=set(entry.get("forbidden_rule_ids", [])),
        ))

    return LiveTarget(
        name=str(data["name"]),
        base_url=base_url_override or str(data["base_url"]),
        probes=probes,
    )
