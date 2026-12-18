"""Coverage: name-keyed and parent-bound seed chaining, structured create repairs, anti-forgery header echo."""
from __future__ import annotations

import json
from typing import Any

import httpx

from falsifyrest.engine.fixture_payloads import is_fk_field, repair_payload_from_error
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.acquisition import acquire_live_seeds
from falsifyrest.grounding.routes import extract_param_value, find_item_sub_gets
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}


def _spec(paths: dict[str, Any]) -> OpenAPISpec:
    return OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths})


def _client(spec: OpenAPISpec, routes: dict[str, Any], actors: tuple[str, ...] = ("a",), limit: int = 200) -> HTTPClient:
    def handler(req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor", "a")
        body = routes.get(req.url.path)
        if callable(body):
            body = body(who)
        if body is None:
            return httpx.Response(404, json={"error": "nf"})
        return httpx.Response(200, json=body)

    class _Client(HTTPClient):
        def send(self, probe: Any) -> Any:  # tag the actor on the wire so the stub can answer per actor
            probe.headers["x-actor"] = probe.actor
            return super().send(probe)

    return _Client(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", auth=AuthConfig(type="none")) for n in actors],
        budget=RequestBudget(limit),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )


def test_param_value_follows_the_kind_of_the_parameter_name() -> None:
    item = {"project_id": 6, "name": "dev", "digest": "sha256:ab", "preheat_name": "pn"}
    assert extract_param_value(item, "project_name_or_id") == "dev"
    assert extract_param_value(item, "projectId") == "6"
    assert extract_param_value(item, "reference") == "sha256:ab"
    assert extract_param_value(item, "preheat_name") == "pn"
    assert extract_param_value({"id": 4, "name": "x"}, "id") == "4"
    assert extract_param_value({"id": 4}, "repository_name") is None
    # a "<parent>/<child>" name loses the parent prefix, a name that still has a slash is not bindable
    assert extract_param_value({"name": "lib/img"}, "repository_name", strip_prefixes=("lib",)) == "img"
    assert extract_param_value({"name": "a/b"}, "repository_name") is None


_NESTED = {
    "/projects": {"get": {"responses": _OK}},
    "/projects/{project_name}": {"get": {"responses": _OK}},
    "/projects/{project_name}/repositories": {"get": {"responses": _OK}},
    "/projects/{project_name}/repositories/{repository_name}": {"get": {"responses": _OK}},
    "/projects/{project_name}/repositories/{repository_name}/artifacts": {"get": {"responses": _OK}},
    "/projects/{project_name}/repositories/{repository_name}/artifacts/{reference}": {"get": {"responses": _OK}},
    "/projects/{project_name}/preheat/policies": {"get": {"responses": _OK}},
    "/projects/{project_name}/preheat/policies/{policy_name}": {"get": {"responses": _OK}},
}


def test_name_keyed_parents_chain_into_bound_tuples() -> None:
    spec = _spec(_NESTED)
    routes = {
        "/projects": [{"project_id": 1, "name": "p1"}, {"project_id": 2, "name": "p2"}],
        "/projects/p1/repositories": [{"id": 9, "name": "p1/web"}],
        "/projects/p2/repositories": [{"id": 9, "name": "p2/web"}],
        "/projects/p1/repositories/web/artifacts": [{"id": 5, "digest": "sha256:aa"}],
        "/projects/p1/preheat/policies": [{"id": 3, "name": "pol"}],
    }
    client = _client(spec, routes)
    pool = acquire_live_seeds(client=client, openapi=spec, seed_pool=SeedPool())
    paths = {r.item_path for r in pool.all_resources()}
    assert "/projects/p1" in paths
    # the same child id under two parents stays two seeds, each bound to its own parent
    assert {"/projects/p1/repositories/web", "/projects/p2/repositories/web"} <= paths
    assert "/projects/p1/repositories/web/artifacts/sha256:aa" in paths
    # a collection under several literal segments is reached too
    assert "/projects/p1/preheat/policies/pol" in paths
    child = pool.find_by_item_path("/projects/p2/repositories/web")
    assert child is not None and child.parent_path == "/projects/p2"
    assert client.budget.by_stage.get("acquisition") == client.budget.used


def test_per_actor_buckets_still_separate_restricted_ids() -> None:
    spec = _spec(_NESTED)
    routes = {
        "/projects": lambda who: [{"project_id": 1, "name": "p1"}] if who == "a" else [{"project_id": 2, "name": "p2"}],
        "/projects/p1/repositories": [{"id": 1, "name": "p1/x"}],
        "/projects/p2/repositories": [{"id": 1, "name": "p2/y"}],
    }
    pool = acquire_live_seeds(client=_client(spec, routes, actors=("a", "b")), openapi=spec, seed_pool=SeedPool())
    assert {"p1", "p2"} <= pool.restricted_ids()
    assert pool.shared_ids() == set()


def test_listing_without_item_route_binds_its_leaf_sub_read() -> None:
    spec = _spec({
        "/jobs": {"get": {"responses": _OK}},
        "/jobs/{job_id}": {"get": {"responses": _OK}},
        "/jobs/{job_id}/tasks": {"get": {"responses": _OK}},
        "/jobs/{job_id}/tasks/{task_id}/log": {"get": {"responses": _OK}},
    })
    routes = {"/jobs": [{"id": 1}], "/jobs/1/tasks": [{"id": 7}]}
    pool = acquire_live_seeds(client=_client(spec, routes), openapi=spec, seed_pool=SeedPool())
    leaf = pool.find_by_item_path("/jobs/1/tasks/7/log")
    assert leaf is not None and leaf.operation_path == "/jobs/{job_id}/tasks/{task_id}/log"


def test_sub_reads_under_an_item_may_span_several_literal_segments() -> None:
    spec = _spec({
        "/x/{id}": {"get": {"responses": _OK}},
        "/x/{id}/stats": {"get": {"responses": _OK}},
        "/x/{id}/additions/vulns": {"get": {"responses": _OK}},
        "/x/{id}/additions/{name}": {"get": {"responses": _OK}},
    })
    assert {o.path for o in find_item_sub_gets(spec, "/x/{id}")} == {"/x/{id}/stats", "/x/{id}/additions/vulns"}


def test_bare_fk_field_resolves_by_record_type_and_unresolved_optional_one_is_dropped() -> None:
    assert is_fk_field("plan", {"type": "integer"}, {"nutritionplan"})
    assert not is_fk_field("plan", {"type": "integer"}, {"user"})
    spec = _spec({
        "/meals": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object",
            "required": ["plan"],
            "properties": {"plan": {"type": "integer"}, "parentId": {"type": "string"}},
        }}}}, "responses": _OK}},
    })
    pool = SeedPool()
    pool.add(Resource("42", "a", "/plans/{id}", "/plans/42", "/plans", body={"id": 42}))
    client = _client(spec, {})
    mgr = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
    op = spec.get("POST", "/meals")
    assert op is not None
    filled = mgr._fill_foreign_keys(op, "a", {"plan": 1, "parentId": "parentId-val"})
    assert filled == {"plan": 42}


def test_drf_missing_reference_is_repaired_with_a_real_id() -> None:
    pool = SeedPool()
    pool.add(Resource("5", "a", "/measurement-categories/{id}", "/measurement-categories/5", "/measurement-categories"))
    err = {"category": ['Invalid pk "1" - object does not exist.']}
    fixed = repair_payload_from_error(
        {"category": 1, "value": 0}, err, {"properties": {"category": {"type": "integer"}}}, pool, "a", "s1"
    )
    assert fixed == {"category": 5, "value": 0}


def test_hal_errors_drive_link_unique_and_readonly_repairs() -> None:
    pool = SeedPool()
    pool.add(Resource("6", "a", "/projects/{id}", "/projects/6", "/projects"))
    body = {"id": 3, "identifier": "dev", "name": "n", "_links": {"self": {"href": "/x/3"}}}
    err = {
        "_type": "Error",
        "_embedded": {"errors": [
            {"errorIdentifier": "x:PropertyIsReadOnly", "message": "was attempted to be written but is not writable.",
             "_embedded": {"details": {"attribute": "id"}}},
            {"errorIdentifier": "x:PropertyConstraintViolation", "message": "Identifier has already been taken.",
             "_embedded": {"details": {"attribute": "identifier"}}},
            {"errorIdentifier": "x:PropertyConstraintViolation", "message": "Project can't be blank.",
             "_embedded": {"details": {"attribute": "project"}}},
        ]},
    }
    fixed = repair_payload_from_error(body, err, None, pool, "a", "fx_1")
    assert fixed is not None
    assert "id" not in fixed and fixed["identifier"] != "dev" and fixed["identifier"].startswith("dev-")
    assert fixed["_links"]["project"] == {"href": "/projects/6"}


def test_create_repair_follows_a_structured_error_to_a_valid_body() -> None:
    spec = _spec({
        "/things": {"get": {"responses": _OK}, "post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["name"], "properties": {"name": {"type": "string"}},
        }}}}, "responses": _OK}},
        "/things/{id}": {"get": {"responses": _OK}},
    })
    sent: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        sent.append(body)
        if "project" not in body.get("_links", {}):
            return httpx.Response(422, json={"errorIdentifier": "x:PropertyConstraintViolation",
                                             "message": "Project can't be blank.",
                                             "_embedded": {"details": {"attribute": "project"}}})
        return httpx.Response(201, json={"id": 1})

    client = HTTPClient(
        base_url="http://lab", actors=[Actor(name="a", role="user", auth=AuthConfig(type="none"))],
        budget=RequestBudget(50), openapi=spec, transport=httpx.MockTransport(handler),
    )
    pool = SeedPool()
    pool.add(Resource("6", "a", "/projects/{id}", "/projects/6", "/projects"))
    mgr = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
    fx = mgr.create_fixture(owner="a", collection_path="/things")
    assert fx is not None
    assert sent[-1]["_links"]["project"] == {"href": "/projects/6"}
    assert len(sent) <= 4 and client.budget.by_stage.get("mutation_fixture") == len(sent)


def test_anti_forgery_header_seen_in_a_response_is_echoed_on_writes() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={}, headers={"X-Site-CSRF-Token": "tok"})

    client = HTTPClient(
        base_url="http://lab", actors=[Actor(name="a", role="user", auth=AuthConfig(type="none"))],
        budget=RequestBudget(10), transport=httpx.MockTransport(handler),
    )
    from falsifyrest.substrate.models import Probe

    client.send(Probe("1", "a", "GET", "/r"))
    client.send(Probe("2", "a", "POST", "/r", body={}))
    assert "x-site-csrf-token" not in seen[0].headers
    assert seen[1].headers["x-site-csrf-token"] == "tok"
