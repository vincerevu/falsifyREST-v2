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


# --- a parameter-free read whose owner content is not JSON still gets its anonymous case ------------------------

def _grid_stack(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...], *, sub_read_content: bool = False):
    from falsifyrest.engine.experiment import ExperimentRunner
    from falsifyrest.engine.observer import EffectObserver
    from falsifyrest.grid.primitives import CellExecutor
    from falsifyrest.grid.resolver import GridResolver
    from falsifyrest.grounding.identity import IdentityBinder

    budget = RequestBudget(400)
    client = _ActorHeaderClient(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", auth=AuthConfig(type="none"), anonymous=(n == "anonymous")) for n in actors],
        budget=budget, openapi=spec, transport=httpx.MockTransport(handler),
    )
    priors = NamePriors(enabled=True)
    pool = SeedPool()
    queries = QueryCarrier()
    observer = EffectObserver(sub_read_content=sub_read_content)
    identity = IdentityBinder(client=client, openapi=spec, priors=priors)
    fixtures = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=queries)
    runner = ExperimentRunner(client=client, identity=identity, fixtures=fixtures, observer=observer, queries=queries)
    executor = CellExecutor(client=client, openapi=spec, runner=runner, fixtures=fixtures, identity=identity,
                            priors=priors, observer=observer, disposable=True)
    resolver = GridResolver(executor=executor, actors=client.actors, max_cells_per_case=8)
    return client, budget, identity, priors, pool, resolver


def test_listing_read_case_accepts_an_owner_read_that_is_not_json() -> None:
    from falsifyrest.stages.coverage_cases import stage_listing_read_cases

    spec = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/export": {"get": {"responses": _OK, "security": [{"k": []}]}},
        "/status": {"get": {"responses": _OK, "security": [{"k": []}]}},
        "/blank": {"get": {"responses": _OK, "security": [{"k": []}]}},
    }, "components": {"securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "k"}}}})

    def handler(req: httpx.Request) -> httpx.Response:
        if req.headers.get("x-actor") == "anonymous":
            return httpx.Response(401, json={"error": "unauthorized"})
        if req.url.path == "/export":
            return httpx.Response(200, text="name,qty\nwidget,2\n", headers={"content-type": "text/csv"})
        if req.url.path == "/blank":
            return httpx.Response(200, text="", headers={"content-type": "text/plain"})
        return httpx.Response(200, text="<html>app</html>", headers={"content-type": "text/html"})

    client, budget, identity, priors, pool, resolver = _grid_stack(spec, handler, ("alice", "anonymous"))
    for path in ("/export", "/status", "/blank"):
        client.send(Probe(f"seen:{path}", "alice", "GET", path))
    cases: list[Any] = []
    stage_listing_read_cases(client=client, openapi=spec, budget=budget, deadline=Deadline(60), identity=identity,
                             priors=priors, pool=pool, resolver=resolver, declared_channels=[], cases=cases)
    ops = {c.operation for c in cases}
    assert "GET /export" in ops
    # an HTML page or an empty body is no content of the operation: still no case
    assert "GET /status" not in ops and "GET /blank" not in ops
    export = next(c for c in cases if c.operation == "GET /export")
    assert export.tester == "anonymous"


# --- a sub-read whose JSON never names its parent record --------------------------------------------------------

def _obs(path: str, body: Any, actor: str = "alice", status: int = 200) -> Any:
    from falsifyrest.substrate.models import Observation

    return Observation(probe=Probe("p", actor, "GET", path), status_code=status, body_text=__import__("json").dumps(body),
                       body_json=body, content_type="application/json")


def _sub_res() -> Any:
    from falsifyrest.substrate.models import Resource

    return Resource("acme", "alice", "/orgs/{ref}/summary", "/orgs/acme/summary", "/orgs", parent_id="acme",
                    parent_path="/orgs/acme")


def test_sub_read_content_counts_only_with_the_flag_and_only_when_not_empty() -> None:
    from falsifyrest.engine.observer import EffectObserver

    res = _sub_res()
    body = {"repo_count": 2, "quota": {"used": 10}}
    assert not EffectObserver().observe_read(_obs("/orgs/acme/summary", body), expected_resource=res).has_effect
    on = EffectObserver(sub_read_content=True)
    ctrl = on.observe_read(_obs("/orgs/acme/summary", body), expected_resource=res)
    assert ctrl.has_effect and ctrl.detail == "SUB_READ_CONTENT"
    empty = {"count": 0, "next": None, "timestamp": "t1", "results": []}
    assert not on.observe_read(_obs("/orgs/acme/summary", empty), expected_resource=res).has_effect
    # the item route itself (id as last segment) is not a sub-read: still needs the id in the body
    item = _sub_res().__class__("acme", "alice", "/orgs/{ref}", "/orgs/acme", "/orgs", parent_id="x", parent_path="/x")
    assert not on.observe_read(_obs("/orgs/acme", body), expected_resource=item).has_effect


def test_sub_read_tester_content_must_equal_the_owners_records_envelope_aside() -> None:
    from falsifyrest.engine.observer import EffectObserver

    on = EffectObserver(sub_read_content=True)
    res = _sub_res()
    page = {"count": 1, "timestamp": "t1", "results": [{"id": 7, "model": "Relation"}]}
    ctrl = on.observe_read(_obs("/orgs/acme/summary", page), expected_resource=res)
    same = {"count": 1, "timestamp": "t2", "results": [{"id": 7, "model": "Relation"}]}
    other = {"count": 1, "timestamp": "t2", "results": [{"id": 8, "model": "Relation"}]}
    fp = ctrl.fingerprint
    assert on.observe_read(_obs("/orgs/acme/summary", same, "bob"), expected_resource=res, control_fingerprint=fp).has_effect
    assert not on.observe_read(
        _obs("/orgs/acme/summary", other, "bob"), expected_resource=res, control_fingerprint=fp).has_effect


def test_sub_read_case_gets_a_tester_measurement_instead_of_a_failed_control() -> None:
    from falsifyrest.grid.axes import Action, CellOutcome
    from falsifyrest.substrate.models import Resource

    spec = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/orgs/{ref}": {"get": {"responses": _OK}},
        "/orgs/{ref}/summary": {"get": {"responses": _OK}},
    }})

    def handler(req: httpx.Request) -> httpx.Response:
        if req.headers.get("x-actor") == "bob":
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(200, json={"repo_count": 2, "quota": {"used": 10}})

    res = Resource("acme", "alice", "/orgs/{ref}/summary", "/orgs/acme/summary", "/orgs", parent_id="acme",
                   parent_path="/orgs/acme", body={"name": "acme", "org_id": 3})
    outcomes = {}
    for flag in (False, True):
        _c, _b, identity, _p, _pool, resolver = _grid_stack(spec, handler, ("alice", "bob"), sub_read_content=flag)
        identity.is_verified_pair = lambda *_a, **_k: True  # no identity route in this spec
        evs = resolver.resolve_case(resource=res, tester_name="bob", action=Action.READ)
        outcomes[flag] = (evs[0].operation, evs[0].primary_outcome)
    assert outcomes[True] == ("GET /orgs/{ref}/summary", CellOutcome.WITHHELD)
    assert outcomes[False][1] != CellOutcome.WITHHELD


def test_a_record_read_by_short_name_matches_its_qualified_name_only_under_the_same_parent() -> None:
    from falsifyrest.engine.observer import EffectObserver
    from falsifyrest.substrate.models import Resource

    res = Resource("web", "alice", "/orgs/{o}/repos/{r}", "/orgs/acme/repos/web", "/orgs/acme/repos",
                   parent_id="acme", parent_path="/orgs/acme")
    body = {"id": 9, "name": "acme/web", "artifact_count": 2}
    assert not EffectObserver().observe_read(_obs("/orgs/acme/repos/web", body), expected_resource=res).has_effect
    on = EffectObserver(sub_read_content=True)
    assert on.observe_read(_obs("/orgs/acme/repos/web", body), expected_resource=res).has_effect
    # the same short name under another parent is another record
    other = {"id": 10, "name": "globex/web"}
    assert not on.observe_read(_obs("/orgs/acme/repos/web", other), expected_resource=res).has_effect
