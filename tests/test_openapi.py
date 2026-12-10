"""Unit tests for substrate.openapi (OpenAPI 3.x loader, $ref/allOf, security, path matching, payload)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload, load_openapi

SAMPLE_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "MiniAPI", "version": "1.0"},
    "security": [{"bearerAuth": []}],
    "components": {
        "schemas": {
            "BaseEntity": {
                "type": "object",
                "required": ["title"],
                "properties": {
                    "id": {"type": "string", "readOnly": True},
                    "title": {"type": "string", "minLength": 5},
                },
            },
            "DocCreate": {
                "allOf": [
                    {"$ref": "#/components/schemas/BaseEntity"},
                    {
                        "type": "object",
                        "required": ["visibility", "ownerEmail"],
                        "properties": {
                            "visibility": {"type": "string", "enum": ["private", "public"]},
                            "ownerEmail": {"type": "string", "format": "email"},
                            "parentId": {"oneOf": [{"type": "string", "format": "uuid"}, {"type": "null"}]},
                        },
                    },
                ]
            },
            "CyclicNode": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "next": {"$ref": "#/components/schemas/CyclicNode"},
                },
            },
        },
        "parameters": {
            "OwnerFilter": {
                "name": "ownerId",
                "in": "query",
                "schema": {"type": "string"},
            }
        },
    },
    "paths": {
        "/api/health": {
            "get": {
                "security": [],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/api/users/me": {
            "get": {
                "responses": {
                    "200": {
                        "description": "self",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    }
                }
            }
        },
        "/api/users/{id}": {
            "get": {
                "responses": {"200": {"description": "user"}},
            }
        },
        "/api/docs": {
            "parameters": [{"$ref": "#/components/parameters/OwnerFilter"}],
            "get": {
                "responses": {"200": {"description": "list"}},
            },
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/DocCreate"}}
                    }
                },
                "responses": {"201": {"description": "created"}},
            },
        },
        "/api/docs/{docId}": {
            "get": {"responses": {"200": {"description": "doc"}}},
        },
        "/api/cyclic": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/CyclicNode"}}
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}


def test_rejects_swagger_2() -> None:
    with pytest.raises(ValueError, match="OpenAPI 3.x"):
        OpenAPISpec({"swagger": "2.0", "paths": {}})


def test_load_from_json_and_yaml(tmp_path: Path) -> None:
    json_path = tmp_path / "spec.json"
    json_path.write_text(json.dumps(SAMPLE_SPEC), encoding="utf-8")
    spec = load_openapi(json_path)
    assert len(spec.operations) == 7

    yaml_path = tmp_path / "spec.yaml"
    yaml_path.write_text("openapi: '3.1.0'\npaths:\n  /ping:\n    get:\n      responses:\n        '200': {}\n", encoding="utf-8")
    yaml_spec = load_openapi(yaml_path)
    op = yaml_spec.get("GET", "/ping")
    assert op is not None and op.requires_auth is None


def test_security_semantics_inheritance_and_override() -> None:
    spec = OpenAPISpec(SAMPLE_SPEC)
    assert spec.get("GET", "/api/health").requires_auth is False  # explicit []
    assert spec.get("GET", "/api/docs").requires_auth is True  # inherited global bearerAuth

    optional_spec = OpenAPISpec(
        {
            "openapi": "3.0.3",
            "security": [{"bearerAuth": []}],
            "paths": {
                "/public": {"get": {"security": [{}, {"bearerAuth": []}], "responses": {"200": {}}}}
            },
        }
    )
    assert optional_spec.get("GET", "/public").requires_auth is False


def test_path_matching_prefers_static_over_parameterized() -> None:
    spec = OpenAPISpec(SAMPLE_SPEC)
    me_op = spec.match_path("GET", "/api/users/me")
    user_op = spec.match_path("GET", "/api/users/42")
    assert me_op is not None and me_op.path == "/api/users/me"
    assert user_op is not None and user_op.path == "/api/users/{id}"
    assert spec.extract_path_params("/api/docs/{docId}", "/api/docs/abc-123?foo=bar") == {"docId": "abc-123"}


def test_deref_allof_query_params_and_payload_generation() -> None:
    spec = OpenAPISpec(SAMPLE_SPEC)
    get_docs = spec.get("GET", "/api/docs")
    assert get_docs is not None
    assert any(p["name"] == "ownerId" for p in get_docs.query_params)

    post_docs = spec.get("POST", "/api/docs")
    assert post_docs is not None and post_docs.request_schema is not None
    payload = generate_payload(post_docs.request_schema, overrides={"title": "CustomDoc"})
    assert "id" not in payload  # readOnly skipped
    assert payload["title"] == "CustomDoc"
    assert payload["visibility"] == "private"
    assert "@example.test" in payload["ownerEmail"]
    assert payload["parentId"] == "00000000-0000-4000-8000-000000000001"

    # Cyclic $ref must terminate cleanly without RecursionError
    cyclic_op = spec.get("POST", "/api/cyclic")
    assert cyclic_op is not None
    cyclic_payload = generate_payload(cyclic_op.request_schema)
    assert isinstance(cyclic_payload, dict) and "name" in cyclic_payload
