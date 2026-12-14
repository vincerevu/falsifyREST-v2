"""A record whose item route fails for its own owner is read through its own collection listing."""
from __future__ import annotations

import httpx

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grid.axes import Action, CellOutcome
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}
SPEC = OpenAPISpec({
    "openapi": "3.0.3",
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/me": {"get": {"responses": _OK}},
        "/api/projects/{p}/shares": {"get": {"responses": _OK}},
        "/api/projects/{p}/shares/{s}": {"get": {"responses": _OK}},
    },
})
SHARE = {"id": 31, "project_id": 16, "right": 2, "hash": "k3y-31-abcdef"}


def _handler(request: httpx.Request) -> httpx.Response:
    who = request.headers.get("Authorization", "").removeprefix("Bearer tok-")
    path = request.url.path
    if path == "/api/me":
        return httpx.Response(200, json={"id": who, "username": who})
    if path == "/api/projects/16/shares":
        return httpx.Response(200, json=[SHARE])
    return httpx.Response(404, json={"message": "Not Found"})


def test_item_route_broken_for_owner_measures_the_nested_listing() -> None:
    actors = [
        Actor(name="alice", role="member", tenant="a", auth=AuthConfig(type="bearer", static_value="tok-alice")),
        Actor(name="bob", role="member", tenant="b", auth=AuthConfig(type="bearer", static_value="tok-bob")),
    ]
    client = HTTPClient(base_url="http://lab", actors=actors, budget=RequestBudget(200), openapi=SPEC,
                        transport=httpx.MockTransport(_handler))
    binder = IdentityBinder(client=client, openapi=SPEC)
    binder.bootstrap()
    fixtures = FixtureManager(client=client, openapi=SPEC)
    executor = CellExecutor(client=client, openapi=SPEC, runner=ExperimentRunner(client=client, identity=binder,
                            fixtures=fixtures), fixtures=fixtures, identity=binder, disposable=True)
    resolver = GridResolver(executor=executor, actors=client.actors, max_cells_per_case=8)
    share = Resource(resource_id="31", owner="alice", operation_path="/api/projects/{p}/shares/{s}",
                     item_path="/api/projects/16/shares/31", collection_path="/api/projects/16/shares",
                     parent_id="16", parent_path="/api/projects/16", body=SHARE)
    with client:
        evidence = resolver.resolve_case(resource=share, tester_name="bob", action=Action.READ)[0]
    assert evidence.operation == "GET /api/projects/{p}/shares"
    assert evidence.primary_outcome == CellOutcome.SHOWN
