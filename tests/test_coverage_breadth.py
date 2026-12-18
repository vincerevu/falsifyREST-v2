"""Coverage-first scheduling: every bindable operation gets one case before any gets a second."""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import Action
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.coverage_cases import stage_anonymous_create_cases
from falsifyrest.stages.mutation_grid import stage_mutation_grid
from falsifyrest.stages.read_grid import stage_read_grid
from falsifyrest.stages.selection import select_balanced_resources
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Resource, Verdict
from falsifyrest.substrate.openapi import OpenAPISpec

_OPS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]


def _spec(names: list[str], *, writable: bool = False) -> OpenAPISpec:
    paths: dict[str, Any] = {}
    for n in names:
        paths[f"/api/{n}"] = {
            "get": {"responses": {"200": {"description": "ok"}}},
            "post": {"responses": {"201": {"description": "ok"}}},
        }
        item: dict[str, Any] = {"get": {"responses": {"200": {"description": "ok"}}}}
        if writable:
            body = {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}
            item["patch"] = {"requestBody": body, "responses": {"200": {"description": "ok"}}}
            item["delete"] = {"responses": {"204": {"description": "ok"}}}
        paths[f"/api/{n}/{{id}}"] = item
    return OpenAPISpec({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths})


def _client(spec: OpenAPISpec, budget: RequestBudget, monkeypatch: Any, handler: Any = None) -> HTTPClient:
    for env in ("TOK_O", "TOK_A", "TOK_B"):
        monkeypatch.setenv(env, "t-" + env)
    actors = [
        Actor(name="anonymous", role="ANONYMOUS", anonymous=True),
        Actor(name="owner", role="ADMIN", auth=AuthConfig(type="bearer", env="TOK_O")),
        Actor(name="user_a", role="USER", auth=AuthConfig(type="bearer", env="TOK_A")),
        Actor(name="user_b", role="USER", tenant="t2", auth=AuthConfig(type="bearer", env="TOK_B")),
    ]
    return HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=budget,
        openapi=spec,
        transport=httpx.MockTransport(handler or (lambda req: httpx.Response(404))),
    )


def _seeds(names: list[str], per_op: int = 2) -> list[Resource]:
    return [
        Resource(
            resource_id=str(i),
            owner="owner",
            operation_path=f"/api/{n}/{{id}}",
            item_path=f"/api/{n}/{i}",
            collection_path=f"/api/{n}",
            body={"id": i, "name": "x"},
        )
        for n in names
        for i in range(1, per_op + 1)
    ]


class _RecordingResolver:
    """Stands in for GridResolver: records what is measured, spends a fixed number of requests, judges nothing."""

    def __init__(self, budget: RequestBudget, cost: int) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.budget = budget
        self.cost = cost
        self.executor = SimpleNamespace(identity=SimpleNamespace(verify=lambda name: None))

    def resolve_case(self, *, resource: Resource, tester_name: str, action: Action, **_: Any) -> list[Any]:
        self.calls.append((resource.operation_path, tester_name, action.value))
        self.budget.consume(self.cost)
        return []


def test_selection_order_is_stable_and_not_alphabetical() -> None:
    pool = SeedPool()
    for r in _seeds(_OPS, per_op=1):
        pool.add(r)
    first = [r.operation_path for r in select_balanced_resources(pool, max_per_operation=3, scatter=True)]
    second = [r.operation_path for r in select_balanced_resources(pool, max_per_operation=3, scatter=True)]
    assert first == second
    assert sorted(first) == sorted(f"/api/{n}/{{id}}" for n in _OPS)
    assert first != sorted(first)
    default = [r.operation_path for r in select_balanced_resources(pool, max_per_operation=3)]
    assert default == sorted(default)  # the depth-first schedule keeps its alphabetical order


def test_read_pass_gives_every_operation_a_case_before_any_second_tester(monkeypatch: Any) -> None:
    spec = _spec(_OPS)
    budget = RequestBudget(limit=10_000)
    client = _client(spec, budget, monkeypatch)
    resolver = _RecordingResolver(budget, cost=3)
    try:
        stage_read_grid(
            balanced_resources=_seeds(_OPS),
            client=client,
            openapi=spec,
            budget=budget,
            deadline=Deadline(timeout_seconds=60.0),
            queries=QueryCarrier(),
            priors=NamePriors(enabled=True),
            resolver=resolver,  # type: ignore[arg-type]
            declared_channels=[],
            cases=[],
            pass1_request_cap=3 * len(_OPS),  # room for exactly one cell per operation
            breadth_first=True,
        )
    finally:
        client.close()
    assert sorted({op for op, _, _ in resolver.calls}) == sorted(f"/api/{n}/{{id}}" for n in _OPS)
    assert len(resolver.calls) == len(_OPS)


def test_mutation_pass_gives_every_operation_an_update_and_a_delete_before_depth(monkeypatch: Any) -> None:
    spec = _spec(_OPS, writable=True)
    budget = RequestBudget(limit=10_000)
    client = _client(spec, budget, monkeypatch)
    resolver = _RecordingResolver(budget, cost=15)
    try:
        pool = SeedPool()
        fm = FixtureManager(client=client, openapi=spec, seed_pool=pool)
        executor = CellExecutor(
            client=client, openapi=spec, runner=SimpleNamespace(), fixtures=fm,
            identity=SimpleNamespace(), priors=NamePriors(enabled=True), observer=SimpleNamespace(), disposable=True,
        )
        cfg = SimpleNamespace(
            grid=SimpleNamespace(enable_write_delete=True, enable_lifecycle_revoke=True, max_write_fields=4, coverage_first=True),
            safety=SimpleNamespace(protected_operations=()),
        )
        stage_mutation_grid(
            config=cfg,  # type: ignore[arg-type]
            balanced_resources=_seeds(_OPS),
            client=client,
            openapi=spec,
            budget=budget,
            deadline=Deadline(timeout_seconds=60.0),
            pool=pool,
            identity=SimpleNamespace(),  # type: ignore[arg-type]
            priors=NamePriors(enabled=True),
            executor=executor,
            resolver=resolver,  # type: ignore[arg-type]
            declared_channels=[],
            lifecycle_pairs={},
            cases=[],
            mutation_request_cap=15 * 2 * len(_OPS),  # one update and one delete per operation, nothing more
        )
    finally:
        client.close()
    by_op: dict[str, set[str]] = {}
    for op, _tester, action in resolver.calls:
        by_op.setdefault(op, set()).add(action)
    assert sorted(by_op) == sorted(f"/api/{n}/{{id}}" for n in _OPS)
    assert all(acts == {"WRITE", "DELETE"} for acts in by_op.values())


def _create_handler(request: httpx.Request) -> httpx.Response:
    anon = "authorization" not in request.headers
    if request.method == "DELETE":
        return httpx.Response(204)
    if request.url.path == "/api/guarded":
        return httpx.Response(401, json={"detail": "Not authenticated"}) if anon else httpx.Response(201, json={"id": 7})
    if request.url.path == "/api/open":
        return httpx.Response(201, json={"id": 9, "name": "made"})
    return httpx.Response(404)


def test_anonymous_create_cases_cover_posts_with_the_ordinary_verdict_rule(monkeypatch: Any) -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "security": [{"bearer": []}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            p: {
                "get": {"responses": {"200": {"description": "ok"}}},
                "post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object", "properties": {"name": {"type": "string"}}}}}},
                    "responses": {"201": {"description": "ok"}},
                },
            }
            for p in ("/api/guarded", "/api/open", "/api/login")
        },
    }
    spec = OpenAPISpec(doc)
    budget = RequestBudget(limit=500)
    client = _client(spec, budget, monkeypatch, handler=_create_handler)
    cases: list[Any] = []
    try:
        stage_anonymous_create_cases(
            client=client,
            openapi=spec,
            budget=budget,
            deadline=Deadline(timeout_seconds=60.0),
            priors=NamePriors(enabled=True),
            fixtures=FixtureManager(client=client, openapi=spec, seed_pool=SeedPool()),
            protected=[],
            cases=cases,
        )
    finally:
        client.close()
    verdicts = {c.operation: (c.verdict, c.reason) for c in cases}
    assert "POST /api/login" not in verdicts  # authentication flows are never probed
    assert verdicts["POST /api/guarded"] == (Verdict.SUPPORTED, "ACCESS_DENIED_BY_SERVER")
    assert verdicts["POST /api/open"][0] == Verdict.VIOLATED
    assert json.dumps(sorted(verdicts))  # one case per probed operation, none duplicated
    assert len(cases) == 2


def test_yaml_configs_turn_coverage_first_on_and_hand_built_ones_do_not(tmp_path: Any) -> None:
    from falsifyrest.config import GridConfig, load_config

    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        "target:\n  base_url: http://x\n  openapi: o.json\nactors:\n  - name: anonymous\n    anonymous: true\n",
        encoding="utf-8",
    )
    assert load_config(cfg).grid.coverage_first is True
    assert GridConfig().coverage_first is False
