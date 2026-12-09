"""Importador de especificaciones OpenAPI 3.x y Swagger 2.0 (JSON o YAML).

Logica pura: no hace ninguna solicitud de red. Solo valida la
estructura minima y construye un inventario de endpoints declarados,
para compararlo despues contra lo que realmente se observo en el
trafico (ver `coverage.py`).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

import yaml

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")


class OpenApiParseError(Exception):
    """La especificacion no es JSON/YAML valido o le falta estructura minima."""


@dataclass
class ApiParameter:
    name: str
    location: str  # "path" | "query" | "header" | "cookie"
    required: bool
    schema_type: str = "string"


@dataclass
class ApiEndpointSpec:
    path: str
    method: str
    summary: str = ""
    parameters: list[ApiParameter] = field(default_factory=list)
    request_body_content_types: list[str] = field(default_factory=list)
    security_schemes: list[str] = field(default_factory=list)
    documented_responses: list[str] = field(default_factory=list)


@dataclass
class OpenApiSpec:
    title: str
    version: str
    base_path: str
    source_version: str  # "openapi3" | "swagger2"
    endpoints: list[ApiEndpointSpec] = field(default_factory=list)


def _detect_format(text: str, format_hint: str | None) -> str:
    if format_hint in ("json", "yaml"):
        return format_hint
    stripped = text.lstrip()
    return "json" if stripped.startswith("{") else "yaml"


def _load_raw(text: str, format_hint: str | None) -> dict:
    fmt = _detect_format(text, format_hint)
    try:
        if fmt == "json":
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise OpenApiParseError(f"No se pudo parsear como {fmt.upper()}: {exc}") from exc

    if not isinstance(data, dict):
        raise OpenApiParseError("El documento no es un objeto JSON/YAML de nivel superior.")
    return data


def _global_security_schemes(data: dict, source_version: str) -> list[str]:
    if source_version == "swagger2":
        defs = data.get("securityDefinitions", {})
    else:
        defs = (data.get("components") or {}).get("securitySchemes", {})
    return sorted(defs.keys()) if isinstance(defs, dict) else []


def _extract_parameters(raw_params: list, path_level_params: list) -> list[ApiParameter]:
    combined = list(path_level_params or []) + list(raw_params or [])
    params = []
    for raw in combined:
        if not isinstance(raw, dict) or "name" not in raw:
            continue
        schema = raw.get("schema", {})
        schema_type = schema.get("type", raw.get("type", "string")) if isinstance(schema, dict) else raw.get("type", "string")
        params.append(
            ApiParameter(
                name=raw["name"],
                location=raw.get("in", "query"),
                required=bool(raw.get("required", False)),
                schema_type=schema_type or "string",
            )
        )
    return params


def _operation_security(operation: dict, global_security: list[dict] | None) -> list[str]:
    security = operation.get("security", global_security)
    if not security:
        return []
    names = set()
    for requirement in security:
        if isinstance(requirement, dict):
            names.update(requirement.keys())
    return sorted(names)


def parse_openapi(text: str, format_hint: str | None = None) -> OpenApiSpec:
    data = _load_raw(text, format_hint)

    if "openapi" in data:
        source_version = "openapi3"
    elif "swagger" in data:
        source_version = "swagger2"
    else:
        raise OpenApiParseError(
            "No se encontro la clave 'openapi' (3.x) ni 'swagger' (2.0) en el documento."
        )

    paths = data.get("paths")
    if not isinstance(paths, dict):
        raise OpenApiParseError("El documento no tiene una seccion 'paths' valida.")

    info = data.get("info", {}) if isinstance(data.get("info"), dict) else {}
    title = info.get("title", "(sin titulo)")
    version = info.get("version", "")

    if source_version == "swagger2":
        base_path = data.get("basePath", "") or ""
    else:
        servers = data.get("servers") or []
        base_path = ""
        if servers and isinstance(servers[0], dict):
            server_url = servers[0].get("url", "")
            base_path = re.sub(r"^https?://[^/]+", "", server_url)

    global_security = data.get("security")
    endpoints: list[ApiEndpointSpec] = []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_level_params = path_item.get("parameters", [])

        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue

            request_body_types: list[str] = []
            if source_version == "openapi3":
                request_body = operation.get("requestBody", {})
                content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
                request_body_types = sorted(content.keys()) if isinstance(content, dict) else []
            else:
                body_params = [p for p in operation.get("parameters", []) if isinstance(p, dict) and p.get("in") == "body"]
                if body_params:
                    request_body_types = sorted(data.get("consumes", ["application/json"]))

            responses = operation.get("responses", {})
            documented_responses = sorted(str(code) for code in responses.keys()) if isinstance(responses, dict) else []

            endpoints.append(
                ApiEndpointSpec(
                    path=path,
                    method=method.upper(),
                    summary=operation.get("summary", "") or operation.get("operationId", ""),
                    parameters=_extract_parameters(operation.get("parameters", []), path_level_params),
                    request_body_content_types=request_body_types,
                    security_schemes=_operation_security(operation, global_security),
                    documented_responses=documented_responses,
                )
            )

    return OpenApiSpec(
        title=title, version=str(version), base_path=base_path,
        source_version=source_version, endpoints=endpoints,
    )


def path_template_to_regex(path_template: str) -> re.Pattern:
    """Convierte '/users/{id}/posts/{postId}' en una regex que tambien
    hace match con '/users/123/posts/456'.
    """
    escaped = re.escape(path_template)
    # re.escape convierte "{" y "}" en "\{" y "\}"; los reemplazamos por un
    # comodin que acepte cualquier segmento sin barras.
    pattern = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", escaped)
    return re.compile(f"^{pattern}/?$")
