"""Pruebas del importador OpenAPI 3.x / Swagger 2.0 (JSON y YAML)."""
from __future__ import annotations

import json

import pytest

from vulnforge.core.api.openapi_importer import OpenApiParseError, parse_openapi, path_template_to_regex

OPENAPI3_JSON = json.dumps(
    {
        "openapi": "3.0.0",
        "info": {"title": "API de prueba", "version": "1.0"},
        "servers": [{"url": "https://objetivo.test/api/v1"}],
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users": {
                "get": {
                    "summary": "Listar usuarios",
                    "parameters": [{"name": "page", "in": "query", "required": False, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "ok"}},
                },
                "post": {
                    "summary": "Crear usuario",
                    "requestBody": {"content": {"application/json": {}}},
                    "responses": {"201": {"description": "creado"}},
                },
            },
            "/users/{id}": {
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                "get": {"summary": "Obtener usuario", "responses": {"200": {}, "404": {}}},
            },
        },
    }
)

SWAGGER2_YAML = """
swagger: "2.0"
info:
  title: API vieja
  version: "0.9"
basePath: /v0
securityDefinitions:
  apiKey:
    type: apiKey
    in: header
    name: X-Api-Key
paths:
  /items:
    get:
      summary: Listar items
      responses:
        "200":
          description: ok
"""


def test_parses_openapi3_json():
    spec = parse_openapi(OPENAPI3_JSON)
    assert spec.source_version == "openapi3"
    assert spec.title == "API de prueba"
    assert spec.base_path == "/api/v1"
    assert len(spec.endpoints) == 3


def test_openapi3_endpoint_details():
    spec = parse_openapi(OPENAPI3_JSON)
    get_users = next(e for e in spec.endpoints if e.path == "/users" and e.method == "GET")
    assert get_users.summary == "Listar usuarios"
    assert any(p.name == "page" and p.location == "query" for p in get_users.parameters)
    assert get_users.security_schemes == ["bearerAuth"]  # heredado de la seguridad global

    post_users = next(e for e in spec.endpoints if e.path == "/users" and e.method == "POST")
    assert "application/json" in post_users.request_body_content_types

    get_by_id = next(e for e in spec.endpoints if e.path == "/users/{id}")
    assert any(p.name == "id" and p.location == "path" and p.required for p in get_by_id.parameters)
    assert get_by_id.documented_responses == ["200", "404"]


def test_parses_swagger2_yaml():
    spec = parse_openapi(SWAGGER2_YAML, format_hint="yaml")
    assert spec.source_version == "swagger2"
    assert spec.title == "API vieja"
    assert spec.base_path == "/v0"
    assert len(spec.endpoints) == 1
    assert spec.endpoints[0].path == "/items"


def test_autodetects_format_without_hint():
    spec_json = parse_openapi(OPENAPI3_JSON)
    spec_yaml = parse_openapi(SWAGGER2_YAML)
    assert spec_json.source_version == "openapi3"
    assert spec_yaml.source_version == "swagger2"


def test_rejects_document_without_openapi_or_swagger_key():
    with pytest.raises(OpenApiParseError):
        parse_openapi(json.dumps({"info": {"title": "x"}, "paths": {}}))


def test_rejects_document_without_paths():
    with pytest.raises(OpenApiParseError):
        parse_openapi(json.dumps({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}}))


def test_rejects_invalid_json():
    with pytest.raises(OpenApiParseError):
        parse_openapi("{ esto no es json valido", format_hint="json")


def test_rejects_non_object_document():
    with pytest.raises(OpenApiParseError):
        parse_openapi("[1, 2, 3]", format_hint="json")


def test_path_template_to_regex_matches_concrete_values():
    pattern = path_template_to_regex("/users/{id}/posts/{postId}")
    assert pattern.match("/users/123/posts/456")
    assert not pattern.match("/users/123/comments/456")
    assert not pattern.match("/users/123/posts/456/extra")
