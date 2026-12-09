"""Modelo del corpus de validacion: un caso etiquetado es una
transaccion HTTP real mas su ground-truth (que rule_id DEBEN detectarse y
cuales NO deben). Los casos viven en disco como JSON, para que un analista
pueda agregar casos sin tocar codigo.

Formato de un archivo de caso (un objeto, o una lista de objetos):

    {
      "id": "cookie-sin-httponly",
      "description": "Set-Cookie de sesion sin HttpOnly",
      "method": "GET",
      "url": "https://lab.test/login",
      "request_headers": {},
      "response_headers": {"Set-Cookie": "SID=abc; Path=/"},
      "response_body": "<html>...</html>",
      "status_code": 200,
      "engine": "passive",
      "expected_rule_ids": ["cookie-missing-httponly"],
      "forbidden_rule_ids": ["cookie-missing-secure"]
    }

`expected_rule_ids`: deben aparecer (si falta uno -> falso negativo).
`forbidden_rule_ids`: NO deben aparecer (si aparece uno -> falso positivo).
No hace falta etiquetar TODO lo que podria salir: lo que no este en
ninguna de las dos listas no cuenta (salvo en modo estricto del runner).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class LabeledCase:
    id: str
    method: str
    url: str
    response_headers: dict
    response_body: str = ""
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    status_code: int | None = 200
    description: str = ""
    engine: str = "passive"
    expected_rule_ids: set[str] = field(default_factory=set)
    forbidden_rule_ids: set[str] = field(default_factory=set)


class CorpusError(ValueError):
    """Un archivo de caso esta mal formado (falta un campo obligatorio,
    JSON invalido, etc.). Se nombra el archivo para poder corregirlo."""


_REQUIRED = ("id", "method", "url")


def _case_from_dict(data: dict, source: str) -> LabeledCase:
    for key in _REQUIRED:
        if not data.get(key):
            raise CorpusError(f"{source}: falta el campo obligatorio '{key}'")
    return LabeledCase(
        id=str(data["id"]),
        method=str(data["method"]),
        url=str(data["url"]),
        response_headers=dict(data.get("response_headers", {})),
        response_body=str(data.get("response_body", "")),
        request_headers=dict(data.get("request_headers", {})),
        request_body=str(data.get("request_body", "")),
        status_code=data.get("status_code", 200),
        description=str(data.get("description", "")),
        engine=str(data.get("engine", "passive")),
        expected_rule_ids=set(data.get("expected_rule_ids", [])),
        forbidden_rule_ids=set(data.get("forbidden_rule_ids", [])),
    )


def load_corpus(path: str | Path) -> list[LabeledCase]:
    """Carga todos los casos de un archivo .json o de un directorio (todos
    sus .json, recursivo), ordenados por id para que el informe sea
    reproducible. Lanza CorpusError si algun archivo esta mal formado o si
    hay dos casos con el mismo id (un id duplicado arruinaria las
    metricas por caso)."""
    root = Path(path)
    if root.is_dir():
        files = sorted(root.rglob("*.json"))
    elif root.is_file():
        files = [root]
    else:
        raise CorpusError(f"No existe el corpus: {root}")

    cases: list[LabeledCase] = []
    seen_ids: dict[str, str] = {}
    for file in files:
        try:
            raw = json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise CorpusError(f"{file}: JSON invalido ({exc})") from exc
        entries = raw if isinstance(raw, list) else [raw]
        for entry in entries:
            if not isinstance(entry, dict):
                raise CorpusError(f"{file}: cada caso debe ser un objeto JSON")
            case = _case_from_dict(entry, str(file))
            if case.id in seen_ids:
                raise CorpusError(
                    f"id de caso duplicado '{case.id}' en {file} y {seen_ids[case.id]}"
                )
            seen_ids[case.id] = str(file)
            cases.append(case)

    return sorted(cases, key=lambda c: c.id)
