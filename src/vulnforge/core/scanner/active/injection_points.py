"""Deteccion y mutacion de "puntos de inyeccion": parametros de query,
campos de un formulario `application/x-www-form-urlencoded` y valores
hoja de un cuerpo `application/json`.

Logica pura (sin red): se puede probar sin levantar ningun servidor.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


@dataclass
class InjectionPoint:
    name: str
    location: str  # "query" | "form" | "json"
    original_value: str
    json_path: tuple | None = None  # solo cuando location == "json"


def _get_header(headers: dict, name: str) -> str | None:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return value
    return None


def _walk_json(node, path: tuple) -> list[InjectionPoint]:
    points: list[InjectionPoint] = []
    if isinstance(node, dict):
        for key, value in node.items():
            points.extend(_walk_json(value, path + (key,)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            points.extend(_walk_json(value, path + (index,)))
    elif isinstance(node, (str, int, float)) and not isinstance(node, bool):
        points.append(
            InjectionPoint(
                name=".".join(str(p) for p in path) or "(raiz)",
                location="json",
                original_value=str(node),
                json_path=path,
            )
        )
    return points


def extract_injection_points(method: str, url: str, headers: dict, body: str) -> list[InjectionPoint]:
    points: list[InjectionPoint] = []

    query = urlsplit(url).query
    for key, value in parse_qsl(query, keep_blank_values=True):
        points.append(InjectionPoint(name=key, location="query", original_value=value))

    content_type = (_get_header(headers, "content-type") or "").lower()
    if body and "application/x-www-form-urlencoded" in content_type:
        for key, value in parse_qsl(body, keep_blank_values=True):
            points.append(InjectionPoint(name=key, location="form", original_value=value))
    elif body and "application/json" in content_type:
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            data = None
        if data is not None:
            points.extend(_walk_json(data, ()))

    return points


def _set_json_path(data, path: tuple, value: str) -> None:
    node = data
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


def apply_payload(url: str, headers: dict, body: str, point: InjectionPoint, payload: str) -> tuple[str, dict, str]:
    """Devuelve (url, headers, body) con `payload` sustituido en el punto
    de inyeccion indicado. Solo se sustituye la primera coincidencia del
    nombre, para no complicar el caso de parametros repetidos.
    """
    new_headers = dict(headers or {})

    if point.location == "query":
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        new_pairs, replaced = [], False
        for key, value in pairs:
            if key == point.name and not replaced:
                new_pairs.append((key, payload))
                replaced = True
            else:
                new_pairs.append((key, value))
        new_query = urlencode(new_pairs)
        new_url = urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))
        return new_url, new_headers, body

    if point.location == "form":
        pairs = parse_qsl(body or "", keep_blank_values=True)
        new_pairs, replaced = [], False
        for key, value in pairs:
            if key == point.name and not replaced:
                new_pairs.append((key, payload))
                replaced = True
            else:
                new_pairs.append((key, value))
        return url, new_headers, urlencode(new_pairs)

    if point.location == "json":
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return url, new_headers, body
        _set_json_path(data, point.json_path, payload)
        return url, new_headers, json.dumps(data)

    return url, new_headers, body
