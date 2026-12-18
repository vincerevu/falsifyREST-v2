"""Test-case generation fixes (fixtures, actions, foreign keys, parents, filters), each on a synthetic spec."""
from __future__ import annotations

import json
from typing import Any

import httpx

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}
_CREATED = {"201": {"description": "created"}}


def _spec(paths: dict[str, Any], schemas: dict[str, Any] | None = None) -> OpenAPISpec:
    raw: dict[str, Any] = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths}
    if schemas:
        raw["components"] = {"schemas": schemas}
    return OpenAPISpec(raw)


def _body(props: dict[str, Any], required: list[str] | None = None, media: str = "application/json") -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return {"content": {media: {"schema": schema}}}


class _ActorHeaderClient(HTTPClient):
    def send(self, probe: Any) -> Any:
        probe.headers["x-actor"] = probe.actor
        return super().send(probe)


def _client(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("alice", "bob"), limit: int = 400,
            tenants: dict[str, str] | None = None):
    budget = RequestBudget(limit)
    client = _ActorHeaderClient(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", tenant=(tenants or {}).get(n), auth=AuthConfig(type="none"),
                      anonymous=(n == "anonymous")) for n in actors],
        budget=budget, openapi=spec, transport=httpx.MockTransport(handler),
    )
    return client, budget


def _stack(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("alice", "bob"), *, deep: bool = True,
           tenants: dict[str, str] | None = None, limit: int = 600):
    from falsifyrest.engine.experiment import ExperimentRunner
    from falsifyrest.grid.primitives import CellExecutor
    from falsifyrest.grid.resolver import GridResolver
    from falsifyrest.grounding.identity import IdentityBinder

    client, budget = _client(spec, handler, actors, limit=limit, tenants=tenants)
    priors = NamePriors(enabled=True)
    pool = SeedPool()
    queries = QueryCarrier()
    observer = EffectObserver(sub_read_content=deep)
    identity = IdentityBinder(client=client, openapi=spec, priors=priors)
    identity.is_verified_pair = lambda *_a, **_k: True  # type: ignore[method-assign]
    fixtures = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=queries, deep_payloads=deep)
    runner = ExperimentRunner(client=client, identity=identity, fixtures=fixtures, observer=observer, queries=queries)
    executor = CellExecutor(client=client, openapi=spec, runner=runner, fixtures=fixtures, identity=identity,
                            priors=priors, observer=observer, disposable=True)
    resolver = GridResolver(executor=executor, actors=client.actors, max_cells_per_case=8)
    return client, budget, pool, fixtures, executor, resolver


def _obs(path: str, body: Any, actor: str = "alice", status: int = 200) -> Observation:
    return Observation(probe=Probe("p", actor, "GET", path), status_code=status, body_text=json.dumps(body),
                       body_json=body, content_type="application/json")


# --- static sub-read content is no evidence about one parent -----------------------------------------------------

def _summary_res(org: str, owner: str) -> Resource:
    return Resource(org, owner, "/orgs/{ref}/summary", f"/orgs/{org}/summary", "/orgs", parent_id=org,
                    parent_path=f"/orgs/{org}")


def test_sub_read_content_seen_under_two_parents_is_not_object_specific() -> None:
    on = EffectObserver(sub_read_content=True)
    static = {"limits": {"max": 10}, "features": ["a", "b"]}
    acme = _summary_res("acme", "alice")
    first = on.observe_read(_obs("/orgs/acme/summary", static), expected_resource=acme)
    assert first.has_effect and first.detail == "SUB_READ_CONTENT"
    # the tester's own parent shows the very same content
    on.observe_read(_obs("/orgs/globex/summary", static, "bob"), expected_resource=_summary_res("globex", "bob"))
    again = on.observe_read(_obs("/orgs/acme/summary", static, "bob"), expected_resource=acme,
                            control_fingerprint=first.fingerprint)
    assert not again.has_effect and again.detail == "SUB_READ_CONTENT_NOT_SPECIFIC"
    # per-parent content stays evidence
    on2 = EffectObserver(sub_read_content=True)
    a = on2.observe_read(_obs("/orgs/acme/summary", {"repos": 2}), expected_resource=acme)
    on2.observe_read(_obs("/orgs/globex/summary", {"repos": 5}, "bob"), expected_resource=_summary_res("globex", "bob"))
    t = on2.observe_read(_obs("/orgs/acme/summary", {"repos": 2}, "bob"), expected_resource=acme,
                         control_fingerprint=a.fingerprint)
    assert t.has_effect and t.detail == "SUB_READ_CONTENT"


def test_sub_read_case_reads_a_reference_parent_and_drops_static_content() -> None:
    from falsifyrest.grid.axes import Action, CellOutcome

    spec = _spec({
        "/orgs": {"get": {"responses": _OK}},
        "/orgs/{ref}": {"get": {"responses": _OK}},
        "/orgs/{ref}/summary": {"get": {"responses": _OK}},
    })

    def handler_for(static: bool):
        def handler(req: httpx.Request) -> httpx.Response:
            org = req.url.path.split("/")[2]
            if static:
                return httpx.Response(200, json={"limits": {"max": 10}, "features": ["a", "b"]})
            return httpx.Response(200, json={"repos": len(org)})
        return handler

    outcomes = {}
    for static in (True, False):
        client, _b, pool, _f, _e, resolver = _stack(spec, handler_for(static))
        pool.add(Resource("acme", "alice", "/orgs/{ref}", "/orgs/acme", "/orgs", body={"name": "acme"}))
        pool.add(Resource("globex1", "bob", "/orgs/{ref}", "/orgs/globex1", "/orgs", body={"name": "globex1"}))
        res = _summary_res("acme", "alice")
        evs = resolver.resolve_case(resource=res, tester_name="bob", action=Action.READ)
        sent = [o.probe for o in client.ledger]
        outcomes[static] = (evs[0].primary_outcome, sent)
    static_outcome, static_sent = outcomes[True]
    # the reference read went to the tester's own parent, and the static content is not reported as shown
    assert any(p.actor == "bob" and p.path == "/orgs/globex1/summary" for p in static_sent)
    assert static_outcome != CellOutcome.SHOWN
    assert outcomes[False][0] == CellOutcome.SHOWN
