"""Deep grounding: map listings, chained templates, required queries, paging, links, alternate ids, 5xx creates."""
from __future__ import annotations

import json
from typing import Any

import httpx

from falsifyrest.engine.fixture_payloads import ProvisionedFixture  # noqa: F401
from falsifyrest.engine.fixtures import FixtureManager, _writable_only
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.acquisition import acquire_live_seeds, harvest_link_identifiers
from falsifyrest.grounding.harvest_chain import harvest_chained_templates
from falsifyrest.grounding.id_repair import repair_alternate_identifiers
from falsifyrest.grounding.pagination import list_all_pages, next_link
from falsifyrest.grounding.query_binding import bind_required_query
from falsifyrest.grounding.routes import (
    extract_keyed_items,
    extract_resource_id,
    find_item_sub_gets,
    href_path,
    link_identifier,
    location_identifier,
)
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import ValueIndex
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload

_OK = {"200": {"description": "ok"}}


def _spec(paths: dict[str, Any]) -> OpenAPISpec:
    return OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths})


def _client(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("a",), limit: int = 300,
            base: str = "http://lab") -> HTTPClient:
    class _C(HTTPClient):
        def send(self, probe: Any) -> Any:
            probe.headers["x-actor"] = probe.actor
            return super().send(probe)

    return _C(
        base_url=base,
        actors=[Actor(name=n, role="user", auth=AuthConfig(type="none")) for n in actors],
        budget=RequestBudget(limit),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )


def _seq() -> Any:
    n = iter(range(10000))
    return lambda tag: f"{tag}:{next(n)}"


# --- map-keyed listings -------------------------------------------------------------------------------------------

def test_map_keyed_by_name_yields_items_and_records_are_left_alone() -> None:
    assert [i["name"] for i in extract_keyed_items({"public": "true", "auto_scan": "false"})] == ["public", "auto_scan"]
    assert extract_keyed_items({"a": {"size": 1}})[0] == {"name": "a", "size": 1}
    assert extract_keyed_items({"id": 4, "name": "x"}) == []  # a record
    assert extract_keyed_items({"name": "x", "description": "y"}) == []  # ordinary record fields
    assert extract_keyed_items({"items": [{"id": 1}]}) == []  # an array envelope
    assert extract_keyed_items({"total": 3, "a": 1}) == []  # envelope metadata


def test_map_listing_keys_bind_the_child_route() -> None:
    spec = _spec({
        "/projects": {"get": {"responses": _OK}},
        "/projects/{project_id}": {"get": {"responses": _OK}},
        "/projects/{project_id}/metadatas": {"get": {"responses": _OK}},
        "/projects/{project_id}/metadatas/{meta_name}": {"get": {"responses": _OK}},
    })

    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/projects":
            return httpx.Response(200, json=[{"id": 1, "name": "p1"}])
        if p == "/projects/1":
            return httpx.Response(200, json={"id": 1, "name": "p1"})
        if p == "/projects/1/metadatas":
            return httpx.Response(200, json={"public": "true", "auto_scan": "false"})
        return httpx.Response(404, json={})

    with _client(spec, handler) as client:
        pool = acquire_live_seeds(client=client, openapi=spec, seed_pool=SeedPool(), deep=True)
    paths = {r.item_path for r in pool.for_operation("/projects/{project_id}/metadatas/{meta_name}")}
    assert "/projects/1/metadatas/public" in paths


# --- chaining ------------------------------------------------------------------------------------------------------

def test_chain_binds_a_template_whose_parents_have_no_item_route() -> None:
    spec = _spec({
        "/policies": {"get": {"responses": _OK}},
        "/policies/{pid}/executions": {"get": {"responses": _OK}},
        "/policies/{pid}/executions/{eid}/tasks": {"get": {"responses": _OK}},
        "/policies/{pid}/executions/{eid}/tasks/{tid}/logs": {"get": {"responses": _OK}},
    })

    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        table = {
            "/policies": [{"id": 5}],
            "/policies/5/executions": [{"id": 8}],
            "/policies/5/executions/8/tasks": [{"id": 3}],
            "/policies/5/executions/8/tasks/3/logs": {"lines": ["x"]},
        }
        return httpx.Response(200, json=table[p]) if p in table else httpx.Response(404, json={})

    with _client(spec, handler) as client:
        pool = SeedPool()
        added, stats = harvest_chained_templates(
            client=client, openapi=spec, pool=pool, queries=QueryCarrier(), index=ValueIndex(), next_probe_id=_seq()
        )
    got = {r.item_path for r in added}
    # ``/tasks/{tid}`` has no read route: the logs route is bound through the tasks listing alone
    assert "/policies/5/executions/8/tasks/3/logs" in got
    assert stats.templates_bound == len(added) >= 2


def test_chain_uses_spec_values_for_static_path_params() -> None:
    spec = _spec({"/icons/{name}": {"get": {"parameters": [
        {"name": "name", "in": "path", "required": True, "schema": {"type": "string", "enum": ["star", "moon"]}}
    ], "responses": _OK}}})

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"icon": 1}) if req.url.path == "/icons/star" else httpx.Response(404, json={})

    with _client(spec, handler) as client:
        added, _ = harvest_chained_templates(
            client=client, openapi=spec, pool=SeedPool(), queries=QueryCarrier(), index=ValueIndex(), next_probe_id=_seq()
        )
    assert [r.item_path for r in added] == ["/icons/star"]


def test_value_index_matches_parameter_names_by_stem_and_search_words() -> None:
    idx = ValueIndex()
    idx.add_body([{"id": 3, "name": "alice", "project_id": 7}])
    assert idx.candidates("project_id")[0] == "7"
    assert idx.candidates("projectId")[0] == "7"
    assert "alice" in idx.candidates("q")


# --- required query parameters -------------------------------------------------------------------------------------

def test_required_query_is_bound_from_spec_values_and_recorded() -> None:
    spec = _spec({"/labels": {"get": {"parameters": [
        {"name": "scope", "in": "query", "required": True, "schema": {"type": "string", "enum": ["g", "p"]}}
    ], "responses": _OK}}})

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.params.get("scope") == "g":
            return httpx.Response(200, json=[{"id": 1}])
        return httpx.Response(422, json={"message": "scope is required"})

    q, pool = QueryCarrier(), SeedPool()
    with _client(spec, handler, actors=("a", "b")) as client:
        op = spec.get("GET", "/labels")
        assert op is not None
        ok = bind_required_query(client=client, openapi=spec, op=op, concrete_path="/labels", actor="a", queries=q,
                                 index=ValueIndex(), next_probe_id=_seq(), pool=pool)
    assert ok and q.queries_for("GET /labels", "b") == {"scope": "g"}
    assert pool.bound_queries["GET /labels"] == {"scope": "g"}


def test_required_query_takes_ids_of_the_matching_seed_type() -> None:
    spec = _spec({"/tasks": {"get": {"parameters": [
        {"name": "project", "in": "query", "required": True, "schema": {"type": "integer"}}], "responses": _OK}}})
    pool = SeedPool()
    pool.record_container_id("/projects", "a", "42")

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[]) if req.url.params.get("project") == "42" else httpx.Response(400, json={})

    q = QueryCarrier()
    with _client(spec, handler) as client:
        op = spec.get("GET", "/tasks")
        assert op is not None
        assert bind_required_query(client=client, openapi=spec, op=op, concrete_path="/tasks", actor="a", queries=q,
                                   index=ValueIndex(), next_probe_id=_seq(), pool=pool)
    assert q.queries_for("GET /tasks", "a") == {"project": "42"}


def test_error_body_naming_an_undeclared_required_parameter_adds_it() -> None:
    spec = _spec({"/things": {"get": {"parameters": [
        {"name": "space", "in": "query", "schema": {"type": "string", "default": "main"}}], "responses": _OK}}})

    def handler(req: httpx.Request) -> httpx.Response:
        if "space" in req.url.params:
            return httpx.Response(200, json=[{"id": 1}])
        return httpx.Response(400, json={"error": "missing parameter space"})

    q = QueryCarrier()
    with _client(spec, handler) as client:
        op = spec.get("GET", "/things")
        assert op is not None
        assert bind_required_query(client=client, openapi=spec, op=op, concrete_path="/things", actor="a", queries=q,
                                   index=ValueIndex(), next_probe_id=_seq(), error_text='{"error": "missing parameter space"}')
    assert q.queries_for("GET /things", "a") == {"space": "main"}


def test_query_binding_is_bounded() -> None:
    spec = _spec({"/x": {"get": {"parameters": [
        {"name": "k", "in": "query", "required": True, "schema": {"type": "string", "enum": ["1", "2", "3", "4", "5"]}}],
        "responses": _OK}}})
    with _client(spec, lambda r: httpx.Response(422, json={"m": "bad"})) as client:
        op = spec.get("GET", "/x")
        assert op is not None
        assert not bind_required_query(client=client, openapi=spec, op=op, concrete_path="/x", actor="a",
                                       queries=QueryCarrier(), index=ValueIndex(), next_probe_id=_seq())
        assert len(client.ledger) <= 4


# --- pagination, links ---------------------------------------------------------------------------------------------

def test_next_link_from_body_header_and_hal() -> None:
    base = "/api/v3"

    def obs(body: Any, headers: dict[str, str] | None = None) -> Any:
        from falsifyrest.substrate.models import Observation
        return Observation(Probe("p", "a", "GET", "/l"), 200, headers=headers or {}, body_json=body)

    assert next_link(obs({"next": "http://h/api/v3/l?page=2"}), base) == ("/l", {"page": "2"})
    assert next_link(obs({"_links": {"nextByOffset": {"href": "/api/v3/l?offset=2"}}}), base) == ("/l", {"offset": "2"})
    assert next_link(obs([], {"link": '<http://h/l?page=3>; rel="next", <http://h/l?page=1>; rel="prev"'})) == ("/l", {"page": "3"})
    assert next_link(obs({"links": {"next": None}})) is None


def test_pages_are_followed_with_a_bound_and_stop_on_repeats() -> None:
    spec = _spec({"/l": {"get": {"parameters": [{"name": "page", "in": "query", "schema": {"type": "integer"}}],
                                  "responses": _OK}}})
    hits: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        page = int(req.url.params.get("page", "1"))
        hits.append(str(page))
        return httpx.Response(200, json={"items": [{"id": page * 10}], "next": f"/l?page={page + 1}"})

    with _client(spec, handler) as client:
        op = spec.get("GET", "/l")
        assert op is not None
        first = client.send(Probe("f", "a", "GET", "/l", tag="acquisition"))
        items = list_all_pages(client=client, op=op, first=first, actor="a", query={}, next_probe_id=_seq())
    assert [i["id"] for i in items] == [10, 20, 30]  # first page + MAX_EXTRA_PAGES
    assert len(hits) == 3


def test_declared_offset_param_pages_and_repeat_stops_walk() -> None:
    spec = _spec({"/l": {"get": {"parameters": [{"name": "offset", "in": "query", "schema": {"type": "integer"}}],
                                  "responses": _OK}}})

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"id": 1}])  # ignores offset: the same page again

    with _client(spec, handler) as client:
        op = spec.get("GET", "/l")
        assert op is not None
        first = client.send(Probe("f", "a", "GET", "/l", tag="acquisition"))
        items = list_all_pages(client=client, op=op, first=first, actor="a", query={}, next_probe_id=_seq())
    assert len(items) == 1 and len(client.ledger) == 2


def test_next_page_of_another_route_is_not_followed() -> None:
    spec = _spec({"/l": {"get": {"responses": _OK}}, "/other": {"get": {"responses": _OK}}})
    with _client(spec, lambda r: httpx.Response(200, json={"items": [{"id": 1}], "next": "/other?x=1"})) as client:
        op = spec.get("GET", "/l")
        assert op is not None
        first = client.send(Probe("f", "a", "GET", "/l", tag="acquisition"))
        list_all_pages(client=client, op=op, first=first, actor="a", query={}, next_probe_id=_seq())
        assert len(client.ledger) == 1


def test_hal_identifiers_and_location_header() -> None:
    assert link_identifier({"_links": {"self": {"href": "/api/v3/projects/7"}}}, "/api/v3") == "7"
    assert extract_resource_id({"name": "x", "_links": {"self": {"href": "/api/v3/projects/7"}}}) == "7"
    assert location_identifier({"Location": "http://h/api/things/abc"}) == "abc"
    assert location_identifier({}) is None
    assert href_path("http://h:8/api/v3/x?y=1", "/api/v3") == "/x"
    spec = _spec({"/api/v3/projects/{id}": {"get": {"responses": _OK}}})
    body = {"_embedded": {"elements": [{"id": 1, "_links": {"project": {"href": "/api/v3/projects/9"}}}]}}
    with _client(spec, lambda r: httpx.Response(200, json=body), base="http://lab/api/v3") as client:
        client.send(Probe("p", "a", "GET", "/api/v3/x"))
        pool = SeedPool()
        assert harvest_link_identifiers(client, spec, pool) == 1
    assert pool.ids_for_path("/projects", actor="a") == ["9"] or pool.ids_for_path("/api/v3/projects", actor="a") == ["9"]


def test_location_header_names_the_created_record() -> None:
    spec = _spec({
        "/things": {"get": {"responses": _OK}, "post": {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}}},
            "responses": {"201": {"description": "c"}}}},
        "/things/{id}": {"get": {"responses": _OK}},
    })

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            return httpx.Response(201, headers={"Location": "/things/77"})
        return httpx.Response(200, json={"id": 77, "name": "n"})

    with _client(spec, handler) as client:
        fx = FixtureManager(client=client, openapi=spec, seed_pool=SeedPool(), queries=QueryCarrier())
        made = fx.create_fixture(owner="a", collection_path="/things")
    assert made is not None and made.resource.resource_id == "77"


# --- alternate identifiers -----------------------------------------------------------------------------------------

def test_deep_repair_readdresses_by_name_and_remembers_the_field() -> None:
    pool = SeedPool()
    pool.add(Resource("5", "a", "/repos/{ref}", "/repos/5", "/repos", body={"id": 5, "name": "web"}))

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"name": "web"}) if req.url.path == "/repos/web" else httpx.Response(422, json={})

    with _client(_spec({"/repos/{ref}": {"get": {"responses": _OK}}}), handler) as client:
        n = repair_alternate_identifiers(client=client, pool=pool, queries=QueryCarrier(), next_probe_id=_seq(), deep=True)
    assert n == 1 and pool.all_resources()[0].item_path == "/repos/web"
    assert pool.binding_fields == {"/repos/{ref}": "name"}


def test_deep_repair_reowns_a_seed_another_actor_can_read() -> None:
    pool = SeedPool()
    pool.add(Resource("5", "a", "/repos/{ref}", "/repos/5", "/repos", body={"id": 5, "name": "web"}))

    def handler(req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor")
        return httpx.Response(200, json={"id": 5}) if (who == "b" and req.url.path == "/repos/5") else httpx.Response(404, json={})

    with _client(_spec({"/repos/{ref}": {"get": {"responses": _OK}}}), handler, actors=("a", "b")) as client:
        repair_alternate_identifiers(client=client, pool=pool, queries=QueryCarrier(), next_probe_id=_seq(), deep=True)
    assert pool.all_resources()[0].owner == "b"


def test_shallow_repair_is_unchanged_for_name_fields() -> None:
    pool = SeedPool()
    pool.add(Resource("5", "a", "/repos/{ref}", "/repos/5", "/repos", body={"id": 5, "name": "web"}))
    with _client(_spec({"/repos/{ref}": {"get": {"responses": _OK}}}), lambda r: httpx.Response(404, json={})) as client:
        assert repair_alternate_identifiers(client=client, pool=pool, queries=QueryCarrier(), next_probe_id=_seq()) == 0
        assert client.ledger == []


# --- child collections as operations -------------------------------------------------------------------------------

def test_child_collections_are_sub_reads_only_on_request() -> None:
    spec = _spec({
        "/projects/{id}": {"get": {"responses": _OK}},
        "/projects/{id}/members": {"get": {"responses": _OK}},
        "/projects/{id}/members/{mid}": {"get": {"responses": _OK}},
        "/projects/{id}/summary": {"get": {"responses": _OK}},
    })
    assert [o.path for o in find_item_sub_gets(spec, "/projects/{id}")] == ["/projects/{id}/summary"]
    both = {o.path for o in find_item_sub_gets(spec, "/projects/{id}", include_collections=True)}
    assert both == {"/projects/{id}/summary", "/projects/{id}/members"}


# --- create payloads that crash the server -------------------------------------------------------------------------

def test_clone_keeps_only_writable_declared_fields() -> None:
    schema = {"type": "object", "properties": {"name": {"type": "string"}, "avatar": {"type": "string", "readOnly": True}}}
    assert _writable_only({"name": "n", "avatar": "x", "_type": "User"}, schema) == {"name": "n"}
    assert _writable_only({"a": 1}, {"type": "object"}) == {"a": 1}


def test_full_body_after_a_5xx_on_the_minimal_one() -> None:
    schema = {"type": "object", "required": ["exercise"], "properties": {
        "exercise": {"type": "integer"}, "weight": {"type": "string"}, "unit": {"type": "string"}}}
    minimal = generate_payload(schema, seed="s", required_only=True)
    full = generate_payload(schema, seed="s", required_only=False, max_optional=24)
    assert set(minimal) == {"exercise"} and set(full) == {"exercise", "weight", "unit"}


def test_create_retries_with_full_body_when_minimal_crashes() -> None:
    spec = _spec({
        "/logs": {"get": {"responses": _OK}, "post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["exercise"], "properties": {
                "exercise": {"type": "integer"}, "unit": {"type": "string"}}}}}}, "responses": {"201": {"description": "c"}}}},
        "/logs/{id}": {"get": {"responses": _OK}},
    })
    sent: list[Any] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            body = json.loads(req.content)
            sent.append(body)
            return httpx.Response(201, json={"id": 4, **body}) if "unit" in body else httpx.Response(500, text="<html>boom</html>")
        return httpx.Response(200, json={"id": 4})

    with _client(spec, handler) as client:
        fx = FixtureManager(client=client, openapi=spec, seed_pool=SeedPool(), queries=QueryCarrier())
        made = fx.create_fixture(owner="a", collection_path="/logs")
    assert made is not None and any("unit" in b for b in sent)


def test_placeholder_reference_with_an_empty_declared_producer_is_dropped() -> None:
    spec = _spec({
        "/locations": {"get": {"responses": _OK}, "post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"name": {"type": "string"}, "parentId": {"type": "string"}}}}}},
            "responses": {"201": {"description": "c"}}}},
        "/locations/{id}": {"get": {"responses": _OK}},
    })
    bodies: list[Any] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            body = json.loads(req.content)
            bodies.append(body)
            return httpx.Response(500, json={}) if "parentId" in body else httpx.Response(201, json={"id": 1, **body})
        return httpx.Response(200, json={"id": 1})

    with _client(spec, handler) as client:
        fx = FixtureManager(client=client, openapi=spec, seed_pool=SeedPool(), queries=QueryCarrier())
        fx.register_param_producers([{"consumer_op": "POST /locations", "param_name": "parentId",
                                      "producer_path": "/locations", "param_in": "body"}])
        assert fx.create_fixture(owner="a", collection_path="/locations") is not None
    assert all("parentId" not in b for b in bodies)


def test_deep_passes_share_one_request_cap() -> None:
    spec = _spec({
        "/l": {"get": {"parameters": [{"name": "page", "in": "query", "schema": {"type": "integer"}}], "responses": _OK}},
        "/l/{id}": {"get": {"responses": _OK}},
        "/m/{a}/n/{b}": {"get": {"responses": _OK}},
    })

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/l":
            return httpx.Response(200, json=[{"id": int(req.url.params.get("page", "1"))}])
        return httpx.Response(200, json={"id": 1})

    with _client(spec, handler) as client:
        acquire_live_seeds(client=client, openapi=spec, seed_pool=SeedPool(), deep=True, deep_request_cap=0)
        assert not any(o.probe.path.startswith("/m/") for o in client.ledger)
        assert sum(1 for o in client.ledger if o.probe.path == "/l") == 1  # no extra page
