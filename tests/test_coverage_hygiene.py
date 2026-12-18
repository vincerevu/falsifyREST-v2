"""Coverage work stays evidence-hygienic: seed ownership, foreign-key values and synthesised seeds.

Regression tests for the dev9 losses of the coverage merge (lunary L13-L18, mealie ML-03/05/06, vikunja
VK-04/05/09) and the openwebui knowledge false positives."""
from __future__ import annotations

from typing import Any

import httpx

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.acquisition import acquire_live_seeds
from falsifyrest.grounding.id_repair import repair_alternate_identifiers
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.ownership import synthesize_ownership, visibility_differs
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}


def _spec(paths: dict[str, Any]) -> OpenAPISpec:
    return OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths})


def _client(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("a",), limit: int = 400) -> HTTPClient:
    class _C(HTTPClient):
        def send(self, probe: Any) -> Any:
            probe.headers["x-actor"] = probe.actor
            return super().send(probe)

    return _C(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", auth=AuthConfig(type="none")) for n in actors],
        budget=RequestBudget(limit),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )


def _seq() -> Any:
    n = iter(range(10000))
    return lambda tag: f"{tag}:{next(n)}"


# --- id repair: another actor's successful read is visibility, not ownership (lunary L13-L18) ----------------------

def test_deep_repair_never_reowns_a_seed_its_owner_reads() -> None:
    """lunary: owner_a's dataset read back 200 for owner_a, then admin (same org) read it 200 and became its owner,
    so the embedded-child harvest ran as admin and owner_b's prompts were never seeded."""
    pool = SeedPool()
    pool.add(Resource("d1", "owner_a", "/datasets/{id}", "/datasets/d1", "/datasets",
                      body={"id": "d1", "slug": "ds", "projectId": "p1"}))
    sent: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor", "")
        sent.append((who, req.url.path))
        if req.url.path == "/datasets/d1" and who in ("owner_a", "admin"):
            return httpx.Response(200, json={"id": "d1", "slug": "ds"})
        return httpx.Response(401, json={"message": "Invalid access token"})

    spec = _spec({"/datasets/{id}": {"get": {"responses": _OK}}})
    with _client(spec, handler, actors=("owner_a", "owner_b", "admin")) as client:
        n = repair_alternate_identifiers(client=client, pool=pool, queries=QueryCarrier(), next_probe_id=_seq(), deep=True)
    assert n == 0
    assert pool.all_resources()[0].owner == "owner_a"
    assert [who for who, _ in sent] == ["owner_a"]  # no cross-actor ownership probes at all


def test_deep_repair_never_reowns_even_when_the_owners_read_does_not_address_the_record() -> None:
    """Reading an object is not evidence of owning it (author decision 2026-12-18): no actor other than the recorded
    owner is asked to read the seed, and its owner never changes, even when the owner's own read is a 404."""
    pool = SeedPool()
    pool.add(Resource("5", "a", "/repos/{ref}", "/repos/5", "/repos", body={"id": 5, "name": "web"}))
    sent: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor", "")
        sent.append(who)
        return httpx.Response(200, json={"id": 5}) if (who == "b" and req.url.path == "/repos/5") else httpx.Response(404, json={})

    with _client(_spec({"/repos/{ref}": {"get": {"responses": _OK}}}), handler, actors=("a", "b")) as client:
        repair_alternate_identifiers(client=client, pool=pool, queries=QueryCarrier(), next_probe_id=_seq(), deep=True)
    assert pool.all_resources()[0].owner == "a"
    assert "b" not in sent


# --- deep paging: reaching an object on a later page is not ownership (vikunja VK-04/05/09) -----------------------

def _paged_spec() -> OpenAPISpec:
    page = [{"name": "page", "in": "query", "schema": {"type": "integer"}}]
    return _spec({
        "/tasks": {"get": {"parameters": page, "responses": _OK}},
        "/tasks/{id}": {"get": {"responses": _OK}},
    })


def test_paging_does_not_hand_an_object_to_an_actor_that_only_saw_it_on_a_later_page() -> None:
    """vikunja: `viewer` lists first; its page 1 holds its own task, page 2 a task of `other` it may read. Without
    paging `other` owned task 65; with paging the first observer (`viewer`) took it and the viewer->other read
    became an owner read."""
    pages = {"viewer": [[{"id": 1, "title": "v"}], [{"id": 65, "title": "o"}]], "other": [[{"id": 65, "title": "o"}]]}

    def handler(req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor", "")
        if req.url.path != "/tasks":
            return httpx.Response(404, json={})
        n = int(req.url.params.get("page", "1"))
        mine = pages.get(who, [])
        items = mine[n - 1] if n <= len(mine) else []
        return httpx.Response(200, json={"items": items, "next": f"/tasks?page={n + 1}" if n < len(mine) else None})

    spec = _paged_spec()
    with _client(spec, handler, actors=("viewer", "other")) as client:
        pool = acquire_live_seeds(client=client, openapi=spec, seed_pool=SeedPool(), deep=True)
        paged = [o for o in client.ledger if o.probe.query.get("page") if o.probe.query]
    owners = {r.resource_id: r.owner for r in pool.for_operation("/tasks/{id}")}
    assert paged, "the listing was paged"
    assert owners == {"1": "viewer", "65": "other"}
    # the paged sighting is still recorded as what viewer can see
    assert "65" in pool.ids_for_path("/tasks", actor="viewer")


def test_an_object_only_ever_seen_on_later_pages_is_still_seeded() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        n = int(req.url.params.get("page", "1"))
        items = [{"id": 1}] if n == 1 else ([{"id": 2}] if n == 2 else [])
        return httpx.Response(200, json={"items": items, "next": f"/tasks?page={n + 1}" if n < 2 else None})

    spec = _paged_spec()
    with _client(spec, handler, actors=("a",)) as client:
        pool = acquire_live_seeds(client=client, openapi=spec, seed_pool=SeedPool(), deep=True)
    assert {r.resource_id: r.owner for r in pool.for_operation("/tasks/{id}")} == {"1": "a", "2": "a"}


# --- foreign keys name records by id even when their route is addressed by slug (mealie ML-03/05/06) --------------

def test_fk_value_maps_a_route_binding_value_to_the_record_id() -> None:
    pool = SeedPool()
    pool.record_fk_id("carrot-bowl", "3b47b625-5693-4391-8c1a-5cc1423b7d89")
    assert pool.fk_value("carrot-bowl") == "3b47b625-5693-4391-8c1a-5cc1423b7d89"
    assert pool.fk_value("7") == "7"
    pool.record_fk_id("dup", "id-1")
    pool.record_fk_id("dup", "id-2")  # a slug two records share names neither
    pool.record_fk_id("dup", "id-1")
    assert pool.fk_value("dup") == "dup"


def _recipes_spec() -> OpenAPISpec:
    return _spec({
        "/recipes": {"get": {"responses": _OK}},
        "/recipes/{slug}": {"get": {"responses": _OK}},
        "/comments": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["recipeId", "text"],
            "properties": {"recipeId": {"type": "string", "format": "uuid"}, "text": {"type": "string"}},
        }}}}, "responses": _OK}},
    })


def test_slug_addressed_records_fill_foreign_keys_with_their_id() -> None:
    """mealie: /api/recipes/{slug} seeds are bound by slug since name-keyed binding; the comment, meal-plan and
    shared-recipe creates (and the FK injections built on them) sent the slug as recipeId and got 422."""
    rid = "3b47b625-5693-4391-8c1a-5cc1423b7d89"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/recipes":
            return httpx.Response(200, json={"items": [{"id": rid, "slug": "carrot-bowl", "name": "Carrot bowl"}]})
        if req.url.path == "/recipes/carrot-bowl":
            return httpx.Response(200, json={"id": rid, "slug": "carrot-bowl"})
        return httpx.Response(404, json={})

    spec = _recipes_spec()
    with _client(spec, handler, actors=("admin",)) as client:
        pool = acquire_live_seeds(client=client, openapi=spec, seed_pool=SeedPool(), deep=True)
        seeds = pool.for_operation("/recipes/{slug}")
        assert [r.item_path for r in seeds] == ["/recipes/carrot-bowl"]  # the route binding is kept
        assert pool.fk_value(seeds[0].resource_id) == rid
        mgr = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
        op = spec.get("POST", "/comments")
        assert op is not None
        filled = mgr._fill_foreign_keys(op, "admin", {"recipeId": "recipeId-val", "text": "t"})
    assert filled["recipeId"] == rid


# --- ownership synthesis: a created object in another sharing state than the target's data is not a seed ----------

def test_visibility_differs_compares_only_visibility_fields() -> None:
    lab = Resource("k1", "admin", "/knowledge/{id}", "/knowledge/k1", "/knowledge",
                   body={"id": "k1", "access_control": {"read": {"group_ids": ["g"]}}, "name": "lab"})
    public = Resource("k2", "viewer", "/knowledge/{id}", "/knowledge/k2", "/knowledge",
                      body={"id": "k2", "access_control": None, "name": "made"})
    same = Resource("k3", "viewer", "/knowledge/{id}", "/knowledge/k3", "/knowledge",
                    body={"id": "k3", "access_control": {"read": {"group_ids": ["g"]}}, "name": "other name"})
    plain = Resource("k4", "viewer", "/knowledge/{id}", "/knowledge/k4", "/knowledge", body={"id": "k4"})
    assert visibility_differs(public, [lab])
    assert not visibility_differs(same, [lab])
    assert not visibility_differs(plain, [lab])  # nothing to compare
    assert not visibility_differs(public, [])  # no harvested object of the type


class _KnowledgeApi:
    """The lab's knowledge base is group-restricted; one created through the API is public (``access_control:
    null``), as in Open WebUI."""

    def __init__(self) -> None:
        self.objs: dict[str, dict[str, Any]] = {"/knowledge/1": {"id": 1, "access_control": {"read": {"group_ids": ["g"]}}}}
        self.n = 10

    def handler(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "POST" and path == "/knowledge":
            self.n += 1
            body = {"id": self.n, "name": "x", "access_control": None}
            self.objs[f"/knowledge/{self.n}"] = body
            return httpx.Response(201, json=body)
        if req.method == "DELETE":
            return httpx.Response(200, json={}) if self.objs.pop(path, None) is not None else httpx.Response(404, json={})
        if path in self.objs:
            return httpx.Response(200, json=self.objs[path])
        if path == "/knowledge":
            return httpx.Response(200, json=list(self.objs.values()))
        return httpx.Response(404, json={})


def test_synthesis_does_not_seed_an_object_created_public_where_the_targets_data_is_restricted() -> None:
    spec = _spec({
        "/knowledge": {"get": {"responses": _OK}, "post": {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}}},
            "responses": {"201": {"description": "c"}}}},
        "/knowledge/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    })
    api = _KnowledgeApi()
    with _client(spec, api.handler, actors=("admin", "viewer")) as client:
        for a in ("admin", "viewer"):
            client.send(Probe(f"seen:{a}", a, "GET", "/knowledge"))
        pool = SeedPool()
        pool.add(Resource("1", "admin", "/knowledge/{id}", "/knowledge/1", "/knowledge", body=api.objs["/knowledge/1"]))
        fixtures = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
        report, created = synthesize_ownership(
            client=client, openapi=spec, pool=pool, fixtures=fixtures, priors=NamePriors(enabled=True),
            budget=client.budget, deadline=Deadline(60), budget_share=0.5, disposable=True,
        )
    assert {(r.owner, r.resource_id) for r in pool.for_operation("/knowledge/{id}")} == {("admin", "1")}
    assert {"actor": "viewer", "type": "/knowledge/{id}", "reason": "visibility_differs"} in report.failed
    assert len(created) == 1  # still handed back for cleanup


# --- sub-reads only coverage reaches need an owner control that shows something (openwebui valves/spec) -----------

def _tools_spec() -> OpenAPISpec:
    return _spec({
        "/tools/id/{id}": {"get": {"responses": _OK}},
        "/tools/id/{id}/about": {"get": {"responses": _OK}},
        "/tools/id/{id}/valves/spec": {"get": {"responses": _OK}},
    })


def _target(spec: OpenAPISpec, body: Any, sub: str) -> Any:
    from falsifyrest.stages.read_grid import _sub_target

    with _client(spec, lambda req: httpx.Response(200, json=body), actors=("admin", "other")) as client:
        parent = Resource("t1", "admin", "/tools/id/{id}", "/tools/id/t1", "/tools", body={"id": "t1"})
        op = spec.get("GET", sub)
        assert op is not None
        return _sub_target(op, parent, client=client, pool=None, queries=QueryCarrier(), sub_parents={})


def test_coverage_only_sub_read_with_an_empty_owner_control_is_not_measured() -> None:
    """openwebui: GET /tools/id/{id}/valves/spec answers 200 ``null`` to the owner and to everyone else; the
    identical null was scored as a refusal-anchored read of a private tool."""
    spec = _tools_spec()
    assert _target(spec, None, "/tools/id/{id}/valves/spec") is None
    assert _target(spec, {"type": "object", "properties": {"k": {}}}, "/tools/id/{id}/valves/spec") is not None
    # a single-segment sub-read is measured as before, empty or not
    assert _target(spec, None, "/tools/id/{id}/about") is not None
