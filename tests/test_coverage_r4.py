"""Coverage fixes from the r4 coverage audit, each on a synthetic spec (no lab names, no product paths)."""
from __future__ import annotations

from typing import Any

import httpx

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.ownership import synthesize_ownership
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Probe
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}
_CREATED = {"201": {"description": "created"}}
_NAME = {"content": {"application/json": {"schema": {
    "type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}}}


class _ActorHeaderClient(HTTPClient):
    def send(self, probe: Any) -> Any:
        probe.headers["x-actor"] = probe.actor
        return super().send(probe)


def _client(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("alice", "bob"), limit: int = 400):
    budget = RequestBudget(limit)
    client = _ActorHeaderClient(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", auth=AuthConfig(type="none")) for n in actors],
        budget=budget, openapi=spec, transport=httpx.MockTransport(handler),
    )
    return client, budget


# --- ownership synthesis keeps the create route's trailing slash -------------------------------------------------

SLASH_SPEC = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
    "/api/widgets/": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/api/widgets/{id}/": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/api/widgets/{id}/parts/": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/api/widgets/{id}/parts/{pid}/": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
}})


class _SlashOnlyApi:
    """Routes only ``.../`` paths (a bare path is refused like a CSRF/redirect failure); records each creator."""

    def __init__(self) -> None:
        self.objs: dict[str, str] = {}
        self.n = 10
        self.bare_posts = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        who, path = req.headers.get("x-actor", "?"), req.url.path
        if not path.endswith("/"):
            if req.method == "POST":
                self.bare_posts += 1
            return httpx.Response(403, text="<html>forbidden</html>", headers={"content-type": "text/html"})
        if req.method == "POST":
            parent = path.rstrip("/").rsplit("/", 1)[0] + "/"
            if path.count("/") > 3 and parent not in self.objs:
                return httpx.Response(404, json={})
            self.n += 1
            self.objs[f"{path}{self.n}/"] = who
            return httpx.Response(201, json={"id": self.n, "name": "x"})
        if req.method == "DELETE":
            return httpx.Response(204) if self.objs.pop(path, None) else httpx.Response(404, json={})
        if path in self.objs:
            return httpx.Response(200, json={"id": int(path.rstrip("/").rsplit("/", 1)[1]), "name": "x"})
        return httpx.Response(200, json=[])


def test_synthesis_posts_to_the_slash_terminated_create_route_and_owns_by_creator() -> None:
    api = _SlashOnlyApi()
    client, budget = _client(SLASH_SPEC, api.handler)
    for a in ("alice", "bob"):
        client.send(Probe(f"seen:{a}", a, "GET", "/api/widgets/"))
    pool = SeedPool()
    fixtures = FixtureManager(client=client, openapi=SLASH_SPEC, seed_pool=pool, queries=QueryCarrier())
    report, created = synthesize_ownership(
        client=client, openapi=SLASH_SPEC, pool=pool, fixtures=fixtures, priors=NamePriors(enabled=True),
        budget=budget, deadline=Deadline(60), budget_share=0.5, disposable=True,
    )
    assert api.bare_posts == 0
    assert not report.failed
    # every principal owns a widget and a part under its own widget; the owner is the creator
    owned = {(r.owner, r.operation_path) for r in pool.all_resources()}
    for a in ("alice", "bob"):
        assert (a, "/api/widgets/{id}/") in owned and (a, "/api/widgets/{id}/parts/{pid}/") in owned
    for r in pool.all_resources():
        assert api.objs[r.item_path] == r.owner
        assert r.collection_path.endswith("/")
    assert len(created) == 4


def test_synthesis_stays_off_for_a_hand_built_share() -> None:
    api = _SlashOnlyApi()
    client, budget = _client(SLASH_SPEC, api.handler)
    pool = SeedPool()
    fixtures = FixtureManager(client=client, openapi=SLASH_SPEC, seed_pool=pool, queries=QueryCarrier())
    report, created = synthesize_ownership(
        client=client, openapi=SLASH_SPEC, pool=pool, fixtures=fixtures, priors=NamePriors(enabled=True),
        budget=budget, deadline=Deadline(60), budget_share=0.0, disposable=True,
    )
    assert report.skipped == "disabled" and not created and not api.objs


def test_producer_graph_finds_a_parent_whose_template_names_its_parameter_differently() -> None:
    from falsifyrest.stages.ownership_matrix import build_producer_graph

    spec = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/orgs": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
        "/orgs/{org_ref}": {"get": {"responses": _OK}},
        "/orgs/{org_name}/bots": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
        "/orgs/{org_name}/bots/{bot}": {"get": {"responses": _OK}},
    }})
    types = build_producer_graph(spec, NamePriors(enabled=True))
    bots = types["/orgs/{org_name}/bots/{bot}"]
    assert bots.creatable and bots.parent == "/orgs/{org_ref}"


def test_synthesis_creates_under_a_parent_whose_template_names_its_parameter_differently() -> None:
    spec = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/orgs": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
        "/orgs/{org_ref}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
        "/orgs/{org_name}/bots": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
        "/orgs/{org_name}/bots/{bot}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    }})
    objs: dict[str, str] = {}
    counter = [0]

    def handler(req: httpx.Request) -> httpx.Response:
        who, path = req.headers.get("x-actor", "?"), req.url.path
        if req.method == "POST":
            counter[0] += 1
            objs[f"{path}/{counter[0]}"] = who
            return httpx.Response(201, json={"id": counter[0], "name": "x"})
        if req.method == "DELETE":
            return httpx.Response(204) if objs.pop(path, None) else httpx.Response(404, json={})
        if path in objs:
            return httpx.Response(200, json={"id": int(path.rsplit("/", 1)[1]), "name": "x"})
        return httpx.Response(200, json=[])

    client, budget = _client(spec, handler, actors=("alice",))
    client.send(Probe("seen", "alice", "GET", "/orgs"))
    pool = SeedPool()
    fixtures = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
    synthesize_ownership(
        client=client, openapi=spec, pool=pool, fixtures=fixtures, priors=NamePriors(enabled=True),
        budget=budget, deadline=Deadline(60), budget_share=0.5, disposable=True,
    )
    bots = [r for r in pool.all_resources() if r.operation_path == "/orgs/{org_name}/bots/{bot}"]
    assert len(bots) == 1 and bots[0].owner == "alice" and objs[bots[0].item_path] == "alice"
    assert bots[0].item_path.startswith(bots[0].parent_path + "/bots/")
