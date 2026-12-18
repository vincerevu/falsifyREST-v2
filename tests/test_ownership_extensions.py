"""State-complete synthesis, sharing-relation synthesis and channel discovery by object fingerprinting."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx

from falsifyrest.config import BudgetConfig, GridConfig, load_config
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import (
    DeclaredChannel,
    declared_channels_from_providers,
    register_declared_channel_provider,
)
from falsifyrest.grounding import channel_discovery as cd
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.pipeline import run_scan
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.ownership import cleanup_synthesized, synthesize_ownership
from falsifyrest.stages.ownership_matrix import build_producer_graph
from falsifyrest.stages.ownership_plans import choose_peer, discover_share_routes, discover_state_transitions
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe, Resource, Verdict
from falsifyrest.substrate.openapi import OpenAPISpec
from tests.fixtures.mini_synthlab import MiniSynthLab

_OK = {"200": {"description": "ok"}}
_CREATED = {"201": {"description": "created"}}


def _body(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"content": {"application/json": {"schema": {"type": "object", "properties": props, "required": required or []}}}}


_STATUS = {"type": "string", "enum": ["open", "closed", "deleted"]}
_NAME = _body({"name": {"type": "string"}}, ["name"])

SPEC = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
    "/projects": {"get": {"responses": _OK}, "post": {"requestBody": _NAME, "responses": _CREATED}},
    "/projects/{pid}": {
        "get": {"responses": _OK}, "delete": {"responses": _OK},
        "patch": {"requestBody": _body({"name": {"type": "string"}, "status": _STATUS,
                                        "visibility": {"type": "string", "enum": ["private", "public"]}}),
                  "responses": _OK},
    },
    "/projects/{pid}/archive": {"post": {"responses": _OK}},
    "/projects/{pid}/purge": {"post": {"responses": _OK}},
    "/projects/{pid}/members": {"post": {"requestBody": _body(
        {"userId": {"type": "string"}, "role": {"type": "string", "enum": ["admin", "viewer"]}}, ["userId"]),
        "responses": _CREATED}},
    "/projects/{pid}/members/{uid}": {"delete": {"responses": _OK}},
}})


class StateApi:
    """Projects with a status and an archived flag; the creator owns them; members (granted by the owner) may read."""

    def __init__(self) -> None:
        self.objs: dict[str, dict[str, Any]] = {}
        self.log: list[tuple[str, str, str]] = []
        self.n = 100

    def handler(self, req: httpx.Request) -> httpx.Response:
        who = req.headers.get("x-actor", "?")
        path = req.url.path
        self.log.append((who, req.method, path))
        body = json.loads(req.content) if req.content else {}
        parts = path.strip("/").split("/")
        item = "/" + "/".join(parts[:2]) if len(parts) >= 2 else ""
        obj = self.objs.get(item)
        if req.method == "POST" and path == "/projects":
            self.n += 1
            self.objs[f"/projects/{self.n}"] = {"owner": who, "status": "open", "archived": False, "members": set()}
            return httpx.Response(201, json={"id": self.n, "name": "x", "status": "open"})
        if obj is None:
            return httpx.Response(200, json=[]) if path == "/projects" else httpx.Response(404, json={})
        if len(parts) == 3 and parts[2] == "archive" and req.method == "POST" and obj["owner"] == who:
            obj["archived"] = True
            return httpx.Response(200, json={})
        if len(parts) == 3 and parts[2] == "purge":
            return httpx.Response(200, json={})
        if len(parts) == 3 and parts[2] == "members" and req.method == "POST":
            if obj["owner"] != who:
                return httpx.Response(403, json={})
            obj["members"].add(body.get("userId"))
            return httpx.Response(201, json={"id": body.get("userId")})
        if len(parts) == 4 and parts[2] == "members" and req.method == "DELETE":
            obj["members"].discard(parts[3])
            return httpx.Response(200, json={})
        if len(parts) == 2 and req.method == "PATCH" and obj["owner"] == who:
            obj.update({k: v for k, v in body.items() if k in ("status", "visibility", "name")})
            return httpx.Response(200, json={"id": parts[1], "status": obj["status"]})
        if len(parts) == 2 and req.method == "DELETE":
            return httpx.Response(200, json={}) if self.objs.pop(item, None) else httpx.Response(404, json={})
        if len(parts) == 2 and req.method == "GET":
            if who == obj["owner"] or f"id-{who}" in obj["members"]:
                return httpx.Response(200, json={"id": int(parts[1]), "name": "x", "status": obj["status"],
                                                 "archived": obj["archived"]})
            return httpx.Response(403, json={})
        return httpx.Response(404, json={})


ACTORS = (Actor("alice", "member", "t1", AuthConfig(type="none")), Actor("bob", "viewer", "t1", AuthConfig(type="none")),
          Actor("carol", "admin", "t2", AuthConfig(type="none")))


class _Ident:
    def verify(self, name: str) -> Any:
        return SimpleNamespace(principal=f"id-{name}", unique_values=frozenset())


def _run(api: StateApi, *, limit: int = 600, share: float = 0.5, protected: tuple[str, ...] = (), **kw: Any):
    class _C(HTTPClient):
        def send(self, probe: Any) -> Any:
            probe.headers["x-actor"] = probe.actor
            return super().send(probe)

    budget = RequestBudget(limit)
    client = _C(base_url="http://lab", actors=list(ACTORS), budget=budget, openapi=SPEC,
                transport=httpx.MockTransport(api.handler))
    pool = SeedPool()
    fixtures = FixtureManager(client=client, openapi=SPEC, seed_pool=pool, queries=QueryCarrier())
    for a in ACTORS:
        client.send(Probe(f"seen:{a.name}", a.name, "GET", "/projects"))
    report, created = synthesize_ownership(
        client=client, openapi=SPEC, pool=pool, fixtures=fixtures, priors=NamePriors(enabled=True), budget=budget,
        deadline=Deadline(60), protected=protected, budget_share=share, disposable=True, **kw,
    )
    return client, pool, fixtures, report, created


def _types() -> dict[str, Any]:
    return build_producer_graph(SPEC, NamePriors(enabled=True))


# --- planning -----------------------------------------------------------------------------------------------------

def test_state_transitions_come_from_status_enums_and_item_actions_never_destructive_ones() -> None:
    plan = discover_state_transitions(SPEC, NamePriors(enabled=True), _types(), max_states=5)
    states = [t.state for t in plan["/projects/{pid}"]]
    assert states == ["status=open", "status=closed", "archive"]  # deleted and purge are destructive; visibility is access
    capped = discover_state_transitions(SPEC, NamePriors(enabled=True), _types(), max_states=2)
    assert [t.state for t in capped["/projects/{pid}"]] == ["status=open", "status=closed"]
    blocked = discover_state_transitions(SPEC, NamePriors(enabled=True), _types(), ("POST /projects/{pid}/archive",), 5)
    assert "archive" not in [t.state for t in blocked["/projects/{pid}"]]


def test_share_route_needs_a_grantee_field_and_skips_protected_routes() -> None:
    routes, _ = discover_share_routes(SPEC, NamePriors(enabled=True), _types())
    r = routes["/projects/{pid}"]
    assert (r.grant_path, r.member_field, r.level_field, r.level_value) == ("/projects/{pid}/members", "userId", "role", "viewer")
    assert (r.revoke_path, r.revoke_by_member) == ("/projects/{pid}/members/{uid}", True)
    none, skipped = discover_share_routes(SPEC, NamePriors(enabled=True), _types(), ("POST /projects/{pid}/members",))
    assert not none and skipped["/projects/{pid}/members"] == "protected_or_auth_flow"


def test_peer_is_same_tenant_first_and_never_a_higher_role() -> None:
    alice, bob, carol = ACTORS
    assert choose_peer(alice, ACTORS).name == "bob"
    assert choose_peer(bob, ACTORS) is None  # a viewer shares with nobody above him
    assert choose_peer(carol, ACTORS).name == "alice"  # other tenant, highest role not above hers
    assert choose_peer(alice, [Actor("anon", anonymous=True)]) is None


# --- state synthesis ----------------------------------------------------------------------------------------------

def test_state_synthesis_creates_tagged_objects_per_owner_and_reports_cells() -> None:
    api = StateApi()
    _c, pool, _fx, report, created = _run(api, state_synthesis=True, max_states=3)
    tpl = "/projects/{pid}"
    for actor in ("alice", "bob", "carol"):
        mine = [r for r in pool.for_operation(tpl) if r.owner == actor]
        assert {pool.state_of(r) for r in mine} == {"default", "status=closed", "archive"}
    closed = next(r for r in pool.for_operation(tpl) if pool.state_of(r) == "status=closed")
    assert api.objs[closed.item_path]["status"] == "closed"
    assert pool.tags_for(closed)["state_kind"] == "field"
    archived = next(r for r in pool.for_operation(tpl) if pool.state_of(r) == "archive")
    assert api.objs[archived.item_path]["archived"] is True
    sec = report.to_dict()["state_synthesis"]
    assert sec["cells_creatable"] == 9 and sec["cells_filled"] == sec["cells_creatable"] - 3  # open is the default status
    assert {c["status"] for c in sec["cells"]} == {"filled", "is_default_state"}
    assert not any("/purge" in p for _, _m, p in api.log)
    # default-state cells are unchanged by the extra seeds, and the matrix carries the State dimension
    m = report.matrix_after
    assert m["owned"]["alice"][tpl] == 1 and m["states"]["alice"][tpl] == {"status=closed": 1, "archive": 1}
    assert report.cells_filled_after == report.cells_creatable
    cleanup_synthesized(SimpleNamespace(client=_c, cleanup=_fx.cleanup), created, report)
    assert not api.objs and report.not_cleaned == 0


def test_a_refused_transition_leaves_no_object_and_no_seed() -> None:
    api = StateApi()
    api.objs.clear()
    orig = api.handler

    def deny_archive(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/archive"):
            return httpx.Response(403, json={})
        return orig(req)

    api.handler = deny_archive  # type: ignore[method-assign]
    _c, pool, _fx, report, _created = _run(api, state_synthesis=True, max_states=3)
    assert not [r for r in pool.all_resources() if pool.state_of(r) == "archive"]
    assert {c["status"] for c in report.state["cells"] if c["state"] == "archive"} == {"transition_failed:403"}
    assert len(api.objs) == len(pool.all_resources())  # the objects of refused transitions were deleted again


def test_state_and_sharing_stay_off_without_their_flag_and_share_the_ownership_cap() -> None:
    api = StateApi()
    *_rest, report, _ = _run(api)
    assert report.state == {} and report.sharing == {}
    api2 = StateApi()
    client, pool, _fx, report2, _ = _run(api2, limit=400, share=0.05, state_synthesis=True, sharing=True, identity=_Ident(), max_states=3)
    assert report2.budget_cap == 20 and report2.requests_spent <= 20 + 8


# --- sharing synthesis --------------------------------------------------------------------------------------------

def test_shared_objects_are_visible_to_the_peer_tagged_and_revoked_before_they_are_deleted() -> None:
    api = StateApi()
    client, pool, fixtures, report, created = _run(api, sharing=True, identity=_Ident())
    tpl = "/projects/{pid}"
    shared = [r for r in pool.for_operation(tpl) if pool.tags_for(r).get("relation") == "shared"]
    assert {(r.owner, pool.tags_for(r)["shared_with"]) for r in shared} == {("alice", ("bob",)), ("carol", ("alice",))}
    sec = report.to_dict()["sharing_synthesis"]
    assert sec["cells_creatable"] == 2 and sec["cells_filled"] == 2  # bob, a viewer, has no peer at or below his role
    assert {c["status"] for c in sec["cells"]} == {"filled", "no_eligible_peer"}
    r = next(r for r in shared if r.owner == "alice")
    assert "id-bob" in api.objs[r.item_path]["members"] and pool.relation_of(r, "bob") == "shared"
    assert pool.relation_of(r, "carol") == "foreign" and pool.relation_of(r, "alice") == "owned"
    assert r.resource_id in pool.ids_for_path(r.collection_path or "", actor="bob")
    m = report.matrix_after["relations"]
    assert m["bob"][tpl]["shared"] == 1 and m["alice"][tpl]["shared"] == 1 and m["carol"][tpl]["shared"] == 0
    mark = len(api.log)
    cleanup_synthesized(fixtures, created, report)
    tail = api.log[mark:]
    revoke_at = next(i for i, (w, m_, p) in enumerate(tail) if m_ == "DELETE" and "/members/" in p)
    delete_at = next(i for i, (w, m_, p) in enumerate(tail) if m_ == "DELETE" and p == r.item_path)
    assert revoke_at < delete_at and report.sharing["revoked"] == 2 and not api.objs


def test_a_grant_the_peer_cannot_see_is_not_recorded_and_still_cleaned_up() -> None:
    api = StateApi()
    orig = api.handler

    def inert_grant(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path.endswith("/members"):
            return httpx.Response(201, json={"id": "m1"})  # accepted but nothing granted
        return orig(req)

    api.handler = inert_grant  # type: ignore[method-assign]
    _c, pool, fixtures, report, created = _run(api, sharing=True, identity=_Ident())
    assert not [r for r in pool.all_resources() if pool.tags_for(r).get("relation")]
    assert "grant_not_visible_to_peer" in {c["status"] for c in report.sharing["cells"]}
    cleanup_synthesized(fixtures, created, report)
    assert not api.objs


def test_no_identity_or_protected_route_means_no_grant_is_sent() -> None:
    for kw in ({"identity": None}, {"identity": _Ident(), "protected": ("POST /projects/{pid}/members",)}):
        api = StateApi()
        *_rest, report, _ = _run(api, sharing=True, **kw)
        assert not any(m == "POST" and p.endswith("/members") for _, m, p in api.log)
        assert not report.sharing.get("cells_filled")


# --- channel discovery --------------------------------------------------------------------------------------------

def _obs(path: str, body: Any, *, query: dict[str, Any] | None = None, actor: str = "alice") -> Observation:
    text = json.dumps(body)
    return Observation(Probe("p", actor, "GET", path, query=query or {}), 200, body_text=text, body_json=body,
                       content_type="application/json")


CSPEC = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
    "/boards": {"get": {"responses": _OK}},
    "/boards/{bid}": {"get": {"responses": _OK}},
    "/boards/{bid}/activity": {"get": {"responses": _OK}},
    "/feed": {"get": {"responses": _OK}},
    "/search": {"get": {"responses": _OK}},
    "/cards/{cid}": {"get": {"responses": _OK}},
    "/cards/{cid}/related/{oid}": {"get": {"responses": _OK}},
}})


def _pool() -> SeedPool:
    pool = SeedPool()
    pool.add(Resource("1", "alice", "/boards/{bid}", "/boards/1", "/boards",
                      body={"id": 1, "name": "Quarterly roadmap", "status": "active", "created": "2026-01-01T00:00:00Z",
                            "note": "shared note text", "tag": "abc"}))
    pool.add(Resource("2", "bob", "/boards/{bid}", "/boards/2", "/boards",
                      body={"id": 2, "name": "Incident review", "status": "active", "note": "shared note text"}))
    return pool


def test_fingerprints_use_distinctive_values_only() -> None:
    fps = {f.resource_id: f for f in cd.build_fingerprints(_pool())}
    assert fps["1"].values == ("Quarterly roadmap",) and fps["2"].values == ("Incident review",)
    # "active" is a common token, "abc" is too short, the timestamp is skipped, "shared note text" belongs to both objects


def test_fingerprints_are_found_in_other_operations_and_registered_as_declared_channels() -> None:
    ledger = [
        _obs("/boards/1/activity", [{"event": "renamed", "board": {"id": 1, "name": "Quarterly roadmap"}}]),
        _obs("/boards/2/activity", [{"event": "x", "board": {"id": 2, "name": "Incident review"}}]),
        _obs("/feed", [{"text": "Quarterly roadmap was updated"}]),
        _obs("/boards", [{"id": 1, "name": "Quarterly roadmap"}]),  # the type's own listing: already a channel
        _obs("/boards/1", {"id": 1, "name": "Quarterly roadmap"}),  # the type's own item route
        _obs("/cards/9/related/1", {"title": "Incident review"}),  # route parameters the object cannot fill
        _obs("/search", [{"name": "Quarterly roadmap"}], query={"q": "Quarterly roadmap"}),  # echoed query term
    ]
    report = cd.discover_channels(ledger, _pool(), CSPEC)
    rows = {r["operation"]: r for r in report.by_type["/boards/{bid}"]}
    assert set(rows) == {"/boards/{bid}/activity", "/feed", "/cards/{cid}/related/{oid}"}
    assert rows["/boards/{bid}/activity"]["kind"] == "embedded" and rows["/boards/{bid}/activity"]["registered"]
    assert rows["/boards/{bid}/activity"]["path_template"] == "/boards/{id}/activity"
    assert rows["/feed"]["kind"] == "mention" and rows["/feed"]["registered"]
    assert rows["/cards/{cid}/related/{oid}"] == {
        "operation": "/cards/{cid}/related/{oid}", "kind": "mention", "registered": False,
        "reason": "route_not_fillable_from_object"}
    assert [(d.path_template, d.name.startswith("DECL_")) for d in report.declared] == [
        ("/boards/{id}/activity", True), ("/feed", True)]
    d = report.to_dict()
    assert d["channels_per_type"] == {"/boards/{bid}": 2} and json.dumps(d)


def test_the_provider_is_registered_and_reports_through_its_context() -> None:
    ctx = cd.ChannelDiscoveryContext(ledger=[_obs("/feed", [{"text": "Incident review"}])], pool=_pool(), openapi=CSPEC)
    found = declared_channels_from_providers(ctx, only=(cd.PROVIDER_NAME,))
    assert [d.path_template for d in found] == ["/feed"] and ctx.report is not None and ctx.report.fingerprinted == 2

    def boom(_c: Any) -> list[DeclaredChannel]:
        raise RuntimeError("x")

    register_declared_channel_provider("test_boom", boom)
    assert [d.path_template for d in declared_channels_from_providers(ctx)] == ["/feed"]  # a failing provider is skipped


def test_channel_caps_and_query_bound_routes() -> None:
    ledger = [_obs("/feed", [{"text": "Quarterly roadmap"}], query={"board": "1"}),
              _obs("/boards/1/activity", [{"text": "Quarterly roadmap"}])]
    report = cd.discover_channels(ledger, _pool(), CSPEC)
    reasons = {r["operation"]: r.get("reason") for r in report.by_type["/boards/{bid}"]}
    assert reasons["/feed"] == "query_bound_to_an_object" and reasons["/boards/{bid}/activity"] is None
    assert cd.discover_channels(ledger, _pool(), CSPEC, max_channels=0).declared == []


# --- configuration and verdict neutrality ---------------------------------------------------------------------------

def test_yaml_configs_turn_the_new_flags_on_and_hand_built_ones_do_not(tmp_path: Path) -> None:
    g0 = GridConfig()
    assert not (g0.state_synthesis or g0.sharing_synthesis or g0.channel_discovery) and g0.ownership_max_states == 2
    spec = tmp_path / "o.json"
    spec.write_text("{}")
    cfg = tmp_path / "c.yaml"
    cfg.write_text("target:\n  base_url: http://x\n  openapi: o.json\nactors:\n  - name: a\n    auth: {type: none}\n")
    g = load_config(cfg).grid
    assert g.state_synthesis and g.sharing_synthesis and g.channel_discovery
    assert 0.06 < g.ownership_budget_share <= 0.08


def test_mini_synth_lab_violations_are_a_superset_with_all_three_flags_on(tmp_path: Path) -> None:
    from tests.test_e2e_pipeline import _make_config

    seeds_path: list[Path] = []

    def scan(grid: GridConfig | None, out: Path) -> tuple[set[tuple[str, str]], dict[str, Any], MiniSynthLab]:
        lab = MiniSynthLab()
        out.mkdir()
        # A budget the 78% mutation cap and the 45% read cap do not bind: the run measures the same cases either way.
        cfg = dataclasses.replace(_make_config(out), budget=BudgetConfig(max_requests=4000, timeout_seconds=120.0))
        if grid is not None:
            cfg = dataclasses.replace(cfg, grid=grid)
        summary = run_scan(cfg, transport=httpx.MockTransport(lab.handler))
        violated = {(f.operation, str(f.violation_basis)) for f in summary.findings if f.verdict == Verdict.VIOLATED}
        seeds_path[:] = [summary.output_paths["seeds.json"]]
        return violated, json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8")), lab

    base, base_manifest, _ = scan(None, tmp_path / "a")
    grid = GridConfig(max_cells_per_case=8, deep_grounding=True, ownership_budget_share=0.08, state_synthesis=True,
                      sharing_synthesis=True, channel_discovery=True)
    deep, manifest, lab = scan(grid, tmp_path / "b")
    assert base <= deep
    own = manifest["ownership_matrix"]
    assert own["state_synthesis"]["enabled"] and own["sharing_synthesis"]["enabled"]
    assert manifest["channel_discovery"]["enabled"] and "channels_per_type" in manifest["channel_discovery"]
    assert base_manifest["channel_discovery"] == {"enabled": False} and base_manifest["ownership_matrix"]["enabled"] is False
    assert len(lab.docs) <= 4 + len(own["created"]) - own["cleaned"]
    seeds = json.loads(seeds_path[0].read_text(encoding="utf-8"))
    assert any(r["tags"].get("relation") == "shared" and r["state"] == "default" for r in seeds)
