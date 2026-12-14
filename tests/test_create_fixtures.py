"""Which route creates a fixture, how its item is addressed, and how failed create bodies are retried."""
from __future__ import annotations

import json
from typing import Any

import httpx

from falsifyrest.engine.create_route import item_path_for, resolve_create_op, scalar_identifier
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig
from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload

_ITEM = {"type": "object", "properties": {"id": {"type": "integer"}, "title": {"type": "string", "minLength": 1}}}


def _ok(schema: dict[str, Any] | None = None) -> dict[str, Any]:
    content = {"application/json": {"schema": schema}} if schema else None
    return {"200": {"description": "ok", **({"content": content} if content else {})}}


def _body(schema: dict[str, Any]) -> dict[str, Any]:
    return {"content": {"application/json": {"schema": schema}}}


def _spec(paths: dict[str, Any]) -> OpenAPISpec:
    return OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths})


def _manager(spec: OpenAPISpec, handler: Any) -> tuple[FixtureManager, list[tuple[str, str, Any]]]:
    sent: list[tuple[str, str, Any]] = []

    def record(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        sent.append((req.method, req.url.path, body))
        return handler(req.method, req.url.path, body)

    client = HTTPClient(
        base_url="http://lab",
        actors=[Actor(name="owner", role="OWNER", auth=AuthConfig(type="none"))],
        budget=RequestBudget(100),
        openapi=spec,
        transport=httpx.MockTransport(record),
    )
    return FixtureManager(client=client, openapi=spec), sent


def test_create_suffix_matching_an_update_template_is_not_a_creator() -> None:
    spec = _spec({
        "/projects": {"get": {"responses": _ok()}, "put": {"requestBody": _body(_ITEM), "responses": _ok(_ITEM)}},
        "/projects/{id}": {"get": {"responses": _ok(_ITEM)},
                           "post": {"requestBody": _body(_ITEM), "responses": _ok(_ITEM)}},
    })
    resolved = resolve_create_op(spec, "/projects")
    assert resolved is not None
    assert resolved[0].key == "PUT /projects" and resolved[1] == "/projects"


def test_word_route_answering_with_the_item_object_creates_it() -> None:
    nullable_item = {"anyOf": [_ITEM, {"type": "null"}], "title": "Create"}
    listing = {"type": "array", "items": _ITEM}
    spec = _spec({
        "/chats/": {"get": {"responses": _ok(listing)}},
        "/chats/search": {"post": {"requestBody": _body(_ITEM), "responses": _ok(listing)}},
        "/chats/new": {"post": {"requestBody": _body(_ITEM), "responses": _ok(nullable_item)}},
        "/chats/{id}": {"get": {"responses": _ok({"anyOf": [_ITEM, {"type": "null"}], "title": "Read"})}},
    })
    resolved = resolve_create_op(spec, "/chats/")
    assert resolved is not None and resolved[0].key == "POST /chats/new"
    assert resolved[1] == "/chats/new" and resolved[2] == "/chats"


def test_item_path_follows_the_item_template() -> None:
    assert item_path_for("/api/tools", "/api/tools/id/{id}", "t1") == "/api/tools/id/t1"
    assert item_path_for("/api/tools/create", "/api/tools/id/{id}", "t1") == "/api/tools/id/t1"
    assert item_path_for("/bases/b1/tables", "/tables/{tableId}", "t2") == "/tables/t2"
    assert item_path_for("/projects/5/shares", "/projects/{p}/shares/{s}", "9") == "/projects/5/shares/9"


def test_scalar_identifier_only_for_bare_ids() -> None:
    assert scalar_identifier("my-recipe-2") == "my-recipe-2"
    assert scalar_identifier(42) == "42"
    assert scalar_identifier(True) is None
    assert scalar_identifier("Recipe created") is None


def test_bare_id_create_response_is_confirmed_by_read_back() -> None:
    spec = _spec({
        "/recipes": {"get": {"responses": _ok()}, "post": {"requestBody": _body(_ITEM), "responses": _ok()}},
        "/recipes/{slug}": {"get": {"responses": _ok(_ITEM)}},
    })

    def handler(method: str, path: str, body: Any) -> httpx.Response:
        if method == "POST":
            return httpx.Response(201, json="carrot-bowl-2")
        return httpx.Response(200, json={"id": 9, "slug": "carrot-bowl-2", "title": "x"})

    fm, sent = _manager(spec, handler)
    fx = fm.create_fixture(owner="owner", collection_path="/recipes")
    assert fx is not None and fx.resource.item_path == "/recipes/carrot-bowl-2"
    assert fx.resource.body == {"id": 9, "slug": "carrot-bowl-2", "title": "x"}
    assert [(m, p) for m, p, _ in sent] == [("POST", "/recipes"), ("GET", "/recipes/carrot-bowl-2")]


def test_stage_that_worked_goes_first_and_rejected_sample_is_not_resent() -> None:
    spec = _spec({
        "/foods": {"get": {"responses": _ok()}, "post": {"requestBody": _body(_ITEM), "responses": _ok(_ITEM)}},
        "/foods/{id}": {"get": {"responses": _ok(_ITEM)}},
    })
    calls = {"n": 0}

    def handler(method: str, path: str, body: Any) -> httpx.Response:
        calls["n"] += 1
        if body == {"title": "kept"}:
            return httpx.Response(201, json={"id": calls["n"], "title": "kept"})
        return httpx.Response(400, json={"detail": "already exists"})

    fm, sent = _manager(spec, handler)
    fm.register_sample_payload("POST /foods", {"title": "kept"})
    assert fm.create_fixture(owner="owner", collection_path="/foods") is not None
    first = len(sent)
    assert fm.create_fixture(owner="owner", collection_path="/foods") is not None
    assert len(sent) - first == 1 and sent[-1][2] == {"title": "kept"}

    fm2, sent2 = _manager(spec, lambda m, p, b: httpx.Response(400, json={"detail": "invalid"}))
    fm2.register_sample_payload("POST /foods", {"title": "bad"})
    fm2.create_fixture(owner="owner", collection_path="/foods")
    fm2.create_fixture(owner="owner", collection_path="/foods")
    assert sum(1 for _, _, b in sent2 if b == {"title": "bad"}) == 1


def test_minimal_create_body_from_non_empty_fields_without_nested_links() -> None:
    schema = {"type": "object", "properties": {
        "title": {"type": "string", "minLength": 1},
        "description": {"type": "string"},
        "created_by": {"type": "object", "properties": {"id": {"type": "integer"}, "email": {"type": "string"}}},
    }}
    assert generate_payload(schema, seed="s", required_only=True) == {"title": "s_title-val"}
    loose = {"type": "object", "properties": {
        "name": {"type": "string"},
        "owner": {"type": "object", "properties": {"id": {"type": "integer"}}},
    }}
    assert generate_payload(loose, seed="s", required_only=True) == {"name": "s_name-val"}
    assert "owner" in generate_payload(loose, seed="s")
