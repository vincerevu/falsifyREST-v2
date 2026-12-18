"""Ownership-complete state synthesis: producer graph, ownership matrix, chained creation as each principal."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import GridConfig, load_config
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.pipeline import run_scan
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.ownership import cleanup_synthesized, synthesize_ownership
from falsifyrest.stages.ownership_matrix import build_producer_graph, cell_counts, compute_matrix
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Probe, Resource, Verdict
from falsifyrest.substrate.openapi import OpenAPISpec
from tests.fixtures.mini_synthlab import MiniSynthLab

_OK = {"200": {"description": "ok"}}
_CREATED = {"201": {"description": "created"}}


def _body(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"content": {"application/json": {"schema": {"type": "object", "properties": props, "required": required}}}}


_NAME = _body({"name": {"type": "string"}}, ["name"])

SPEC = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
    "/projects": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/projects/{pid}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/projects/{pid}/robots": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/projects/{pid}/robots/{rid}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/projects/{pid}/robots/{rid}/keys": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/projects/{pid}/robots/{rid}/keys/{kid}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/projects/{pid}/members": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/projects/{pid}/members/{mid}": {"get": {"responses": _OK}},
    "/users": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/users/{uid}": {"get": {"responses": _OK}},
    "/sessions": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/sessions/{sid}": {"get": {"responses": _OK}},
}})


class FakeApi:
    """Objects keyed by path; the creator is recorded; ``carol`` may not create anything."""

    def __init__(self) -> None:
        self.objs: dict[str, str] = {}
        self.log: list[tuple[str, str, str]] = []
        self.n = 100

    def handler(self, req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor", "?")
        path = req.url.path
        self.log.append((who, req.method, path))
        if req.method == "POST":
            if who == "carol":
                return httpx.Response(403, json={"error": "forbidden"})
            parent = path.rsplit("/", 1)[0] if path.count("/") > 1 else ""
            if parent and parent not in self.objs:
                return httpx.Response(404, json={})
            self.n += 1
            item = f"{path}/{self.n}"
            self.objs[item] = who
            return httpx.Response(201, json={"id": self.n, "name": "x"})
        if req.method == "DELETE":
            return httpx.Response(200, json={}) if self.objs.pop(path, None) is not None else httpx.Response(404, json={})
        if path in self.objs:
            return httpx.Response(200, json={"id": int(path.rsplit("/", 1)[1]), "name": "x"})
        if path.count("/") % 2 == 1:  # a collection path
            return httpx.Response(200, json=[])
        return httpx.Response(404, json={})


def _stack(api: FakeApi, actors: tuple[str, ...] = ("alice", "bob", "carol"), limit: int = 400, spec: OpenAPISpec = SPEC):
    class _C(HTTPClient):
        def send(self, probe: Any) -> Any:
            probe.headers["x-actor"] = probe.actor
            return super().send(probe)

    budget = RequestBudget(limit)
    client = _C(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", auth=AuthConfig(type="none")) for n in actors],
        budget=budget, openapi=spec, transport=httpx.MockTransport(api.handler),
    )
    pool = SeedPool()
    fixtures = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
    # every actor has been seen reading successfully
    for a in actors:
        client.send(Probe(f"seen:{a}", a, "GET", "/projects"))
    return client, pool, fixtures, budget


def _run(api: FakeApi, *, share: float = 0.5, disposable: bool = True, protected: tuple[str, ...] = (), **kw: Any):
    client, pool, fixtures, budget = _stack(api, **kw)
    pool.add(Resource("1", "alice", "/projects/{pid}", "/projects/1", "/projects", body={"id": 1}))
    api.objs["/projects/1"] = "alice"
    report, created = synthesize_ownership(
        client=client, openapi=SPEC, pool=pool, fixtures=fixtures, priors=NamePriors(enabled=True), budget=budget,
        deadline=Deadline(60), protected=protected, budget_share=share, disposable=disposable,
    )
    return client, pool, fixtures, report, created


def test_producer_graph_follows_create_routes_and_skips_unsafe_types() -> None:
    types = build_producer_graph(SPEC, NamePriors(enabled=True), protected=("POST /sessions",))
    proj, robot, key = types["/projects/{pid}"], types["/projects/{pid}/robots/{rid}"], types[
        "/projects/{pid}/robots/{rid}/keys/{kid}"]
    assert (proj.parent, robot.parent, key.parent) == (None, "/projects/{pid}", "/projects/{pid}/robots/{rid}")
    assert [proj.depth, robot.depth, key.depth] == [1, 2, 3] and proj.creatable and key.creatable
    assert types["/projects/{pid}/members/{mid}"].skip_reason == "membership"
    assert types["/users/{uid}"].skip_reason == "principal"
    assert types["/sessions/{sid}"].skip_reason == "protected"


def test_matrix_counts_owned_and_seen_cells() -> None:
    types = build_producer_graph(SPEC, NamePriors(enabled=True))
    pool = SeedPool()
    pool.add(Resource("1", "alice", "/projects/{pid}", "/projects/1", "/projects"))
    pool.record_container_id("/projects", "bob", "1")
    m = compute_matrix(types, pool, ["alice", "bob"])
    assert m.owns("alice", "/projects/{pid}") and not m.owns("bob", "/projects/{pid}")
    assert m.seen["bob"]["/projects/{pid}"] == 1
    counts = cell_counts(types, m)
    creatable_types = sum(1 for t in types.values() if t.creatable)
    assert counts == {"creatable": 2 * creatable_types, "filled": 1}


def test_every_authenticated_principal_gets_an_object_at_every_level_parents_first() -> None:
    api = FakeApi()
    client, pool, _fx, report, created = _run(api)
    owners = {path: who for path, who in api.objs.items()}
    # bob owns a project, a robot under his own project and a key under his own robot
    bob_paths = sorted(p for p, w in owners.items() if w == "bob" and p.startswith("/projects"))
    assert [p.count("/") for p in bob_paths] == [2, 4, 6]
    assert bob_paths[1].startswith(bob_paths[0] + "/robots/") and bob_paths[2].startswith(bob_paths[1] + "/keys/")
    # carol may not create: nothing of hers exists and the failure is reported, not retried per level
    assert "carol" not in owners.values()
    assert {f["actor"] for f in report.failed} == {"carol"}
    # created objects are seeds owned by the creating principal
    seeded = {(r.owner, r.operation_path) for r in pool.all_resources()}
    assert ("bob", "/projects/{pid}/robots/{rid}/keys/{kid}") in seeded
    assert ("alice", "/projects/{pid}/robots/{rid}") in seeded
    assert report.cells_filled_after > report.cells_filled_before
    assert report.cells_filled_after <= report.cells_creatable
    # alice already had a project: only her missing levels were created, her project is the parent
    assert any(p.startswith("/projects/1/robots/") and w == "alice" for p, w in owners.items())
    assert len(created) == len(report.created)


def test_matrix_is_reported_before_and_after_with_ratios() -> None:
    api = FakeApi()
    *_, report, _ = _run(api)
    d = report.to_dict()
    assert d["fill_ratio_after"] > d["fill_ratio_before"] and d["matrix_before"]["owned"]["alice"]["/projects/{pid}"] == 1
    assert d["matrix_after"]["owned"]["bob"]["/projects/{pid}"] == 1
    assert d["skipped_types"]["/users/{uid}"] == "principal" and json.dumps(d)


def test_only_a_disposable_enabled_target_is_touched() -> None:
    for kw in ({"disposable": False}, {"share": 0.0}):
        api = FakeApi()
        client, *_rest, report, created = _run(api, **kw)
        assert not created and not report.enabled and not any(m == "POST" for _, m, _ in api.log)


def test_protected_and_membership_and_principal_creates_are_never_sent() -> None:
    api = FakeApi()
    _run(api, protected=("POST /projects/{pid}/robots",))
    posts = {p for _, m, p in api.log if m == "POST"}
    assert not any("/members" in p or p.startswith("/users") for p in posts)
    assert not any("/robots" in p for p in posts)  # protected create, and so its children


def test_budget_share_caps_the_spend_and_cuts_depth_first() -> None:
    api = FakeApi()
    client, pool, _fx, report, _created = _run(api, share=0.01, limit=400)
    assert report.budget_cap == 4 and report.requests_spent <= 4 + 4  # one create may overshoot by its own requests
    created_types = {c["type"] for c in report.created}
    assert "/projects/{pid}/robots/{rid}/keys/{kid}" not in created_types


def test_created_objects_are_removed_children_first() -> None:
    api = FakeApi()
    client, _pool, fixtures, report, created = _run(api)
    mark = len(api.log)
    cleanup_synthesized(fixtures, created, report)
    deletes = [p for _, m, p in api.log[mark:] if m == "DELETE"]
    for path in deletes:  # a child is deleted before the parent it hangs under
        parent = path.rsplit("/", 2)[0]
        if parent in deletes:
            assert deletes.index(path) < deletes.index(parent)
    assert deletes
    # sessions have no delete route in the spec: they are reported as not cleaned, everything else is gone
    assert report.not_cleaned == sum(1 for c in created if c.resource.operation_path == "/sessions/{sid}")
    assert report.cleaned + report.not_cleaned == len(created)
    assert {p for p in api.objs if not p.startswith("/sessions")} == {"/projects/1"}


def test_yaml_configs_turn_the_stage_on_and_hand_built_ones_do_not(tmp_path: Path) -> None:
    assert GridConfig().ownership_budget_share == 0 and not GridConfig().deep_grounding
    spec = tmp_path / "o.json"
    spec.write_text("{}")
    cfg = tmp_path / "c.yaml"
    cfg.write_text("target:\n  base_url: http://x\n  openapi: o.json\nactors:\n  - name: a\n    auth: {type: none}\n")
    g = load_config(cfg).grid
    assert g.deep_grounding and g.ownership_budget_share > 0 and g.coverage_first


def test_scan_with_deep_grounding_and_ownership_keeps_the_verdicts_and_exposes_the_matrix(tmp_path: Path) -> None:
    from tests.test_e2e_pipeline import _make_config

    def verdicts(cfg_grid: GridConfig | None, out: Path) -> tuple[Any, set[tuple[str, str]], dict[str, Any], MiniSynthLab]:
        lab = MiniSynthLab()
        cfg = _make_config(out)
        if cfg_grid is not None:
            cfg = dataclasses.replace(cfg, grid=cfg_grid)
        summary = run_scan(cfg, transport=httpx.MockTransport(lab.handler))
        violated = {(f.operation, str(f.violation_basis)) for f in summary.findings if f.verdict == Verdict.VIOLATED}
        manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
        return summary, violated, manifest, lab

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _, base_violated, base_manifest, _ = verdicts(None, tmp_path / "a")
    grid = GridConfig(max_cells_per_case=8, deep_grounding=True, ownership_budget_share=0.08)
    summary, deep_violated, manifest, lab = verdicts(grid, tmp_path / "b")
    assert base_violated <= deep_violated
    own = manifest["ownership_matrix"]
    assert own["enabled"] and own["cells_filled_after"] >= own["cells_filled_before"]
    assert base_manifest["ownership_matrix"]["enabled"] is False
    assert "grounding" in manifest
    assert len(lab.docs) <= 4 + len(own["created"]) - own["cleaned"]
