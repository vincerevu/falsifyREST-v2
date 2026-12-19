"""Three coverage switches of ``GridConfig``: ``seed_value_binding`` (parameters bound from seeds and observed
values), ``scope_flag_channels`` (scope-widening boolean query flags) and ``shared_parent_actions`` (sub-actions
measured with the tester's standing). Each one off keeps the earlier behaviour; each one on adds its mechanism."""
from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from falsifyrest import pipeline
from falsifyrest.config import GridConfig, load_config
from falsifyrest.engine.experiment_actions import vary_grantee_values
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grounding.channel_discovery import ScopedDeclaredChannel
from falsifyrest.grounding.query_binding import bind_required_query
from falsifyrest.grounding.scope_flags import (
    is_scope_widening_flag,
    scope_flag_channels,
    scope_widening_params,
)
from falsifyrest.grounding.seed_binding import (
    capability_query_channels,
    field_token,
    find_orphan_param_actions,
    is_grant_action,
)
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import ValueIndex, qualified_index_keys
from falsifyrest.stages.mutation_grid import stage_mutation_grid
from falsifyrest.substrate.budget import Deadline
from falsifyrest.substrate.models import Observation, Probe, Resource, ScopeEvidenceSource
from tests.fixtures.bola_lab import BolaLab
from tests.test_casegen import _OK, _body, _client, _spec, _stack
from tests.test_neutrality_bola import _BASE_GRID, FLAGS_ON, _config

NEW_FLAGS = ("seed_value_binding", "scope_flag_channels", "shared_parent_actions")


def _actor(req: httpx.Request) -> str:
    return req.headers.get("x-actor", "")


# --- where the flags live -------------------------------------------------------------------------------------------

def test_new_flags_are_off_in_code_on_in_load_config_and_switch_alone(tmp_path: Path) -> None:
    assert all(getattr(GridConfig(), f) is False for f in NEW_FLAGS)
    (tmp_path / "openapi.json").write_text("{}", encoding="utf-8")
    (tmp_path / "run.yaml").write_text(
        "target:\n  base_url: http://lab\n  openapi: openapi.json\nactors:\n  - name: alice\n  - name: bob\n",
        encoding="utf-8",
    )
    base = load_config(tmp_path / "run.yaml")
    assert all(getattr(base.grid, f) is True for f in NEW_FLAGS)
    assert all(base.effective_settings()["grid"][f] is True for f in NEW_FLAGS)
    for flag in NEW_FLAGS:  # the ablation harness switches one flag; every other grid field stays
        cfg = dataclasses.replace(base, grid=dataclasses.replace(base.grid, **{flag: False}))
        grid = cfg.effective_settings()["grid"]
        assert grid[flag] is False
        assert {k: v for k, v in grid.items() if k != flag} == {
            k: v for k, v in dataclasses.asdict(base.grid).items() if k != flag
        }


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_run_scan_hands_the_flags_to_the_grid_and_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on: bool
) -> None:
    seen: dict[str, Any] = {}
    real_executor = pipeline.CellExecutor

    def executor(**kw: Any) -> Any:
        seen["scope_flags"] = kw.get("scope_flags")
        return real_executor(**kw)

    monkeypatch.setattr(pipeline, "CellExecutor", executor)
    out = tmp_path / "scan"
    out.mkdir()
    grid = GridConfig(**_BASE_GRID, **FLAGS_ON, **{f: on for f in NEW_FLAGS})
    summary = pipeline.run_scan(_config(out, 1500, grid), transport=httpx.MockTransport(BolaLab().handler))
    manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    assert seen["scope_flags"] is on
    assert {f: manifest["effective_settings"]["grid"][f] for f in NEW_FLAGS} == {f: on for f in NEW_FLAGS}
    assert ("coverage_channels" in manifest) is on  # off: the manifest is the one written before


# --- seed_value_binding: capability-token query channels -------------------------------------------------------------

LINK_SPEC = _spec({
    "/links": {"get": {"responses": _OK}},
    "/links/{id}": {"get": {"responses": _OK}},
    "/links/me": {"get": {"parameters": [
        {"name": "key", "in": "query", "schema": {"type": "string"}},
        {"name": "password", "in": "query", "schema": {"type": "string"}},
    ], "responses": _OK}},
    "/auth/token": {"get": {"parameters": [{"name": "token", "in": "query", "schema": {"type": "string"}}],
                            "responses": _OK}},
})


def _link_server(req: httpx.Request) -> httpx.Response:
    path, key = req.url.path, req.url.params.get("key")
    if path == "/links/me":
        return httpx.Response(200, json={"id": "l1", "key": key}) if key == "K1" else httpx.Response(403, json={})
    if path == "/links/l1":
        return httpx.Response(200 if _actor(req) == "alice" else 403, json={"id": "l1", "key": "K1"})
    return httpx.Response(200, json=[{"id": "l1", "key": "K1"}] if _actor(req) == "alice" else [])


def _link_pool(with_key: bool = True) -> SeedPool:
    pool = SeedPool()
    body = {"id": "l1", "key": "K1"} if with_key else {"id": "l1"}
    pool.add(Resource("l1", "alice", "/links/{id}", "/links/l1", "/links", body=body))
    return pool


def test_capability_query_channel_is_scoped_to_the_type_that_carries_the_field() -> None:
    (chan,) = capability_query_channels(LINK_SPEC, _link_pool())
    assert isinstance(chan, ScopedDeclaredChannel)
    assert chan.path_template == "/links/me" and chan.query == {"key": field_token("key")}
    assert chan.resource_types == frozenset({"/links/{id}"})
    # no object carries the field: no channel; an authentication route never becomes one
    assert capability_query_channels(LINK_SPEC, _link_pool(with_key=False)) == []


def test_declared_query_value_is_filled_from_the_object_and_reads_it() -> None:
    (chan,) = capability_query_channels(LINK_SPEC, _link_pool())
    client, _b, _p, _f, executor, _r = _stack(LINK_SPEC, _link_server)
    cell = Cell(ActorSlot.TESTER, chan.name, StateChange.DEFAULT, Action.READ)
    res = Resource("l1", "alice", "/links/{id}", "/links/l1", "/links", body={"id": "l1", "key": "K1"})
    m = executor.execute(cell, resource=res, actor_name="bob", declared_channels={chan.name: chan})
    assert m.outcome == CellOutcome.SHOWN
    assert {o.probe.actor: o.probe.query for o in client.ledger} == {"alice": {"key": "K1"}, "bob": {"key": "K1"}}
    bare = Resource("l2", "alice", "/links/{id}", "/links/l2", "/links", body={"id": "l2"})
    before = len(client.ledger)
    m2 = executor.execute(cell, resource=bare, actor_name="bob", declared_channels={chan.name: chan})
    assert m2.outcome == CellOutcome.UNAVAILABLE and m2.detail == "CHANNEL_UNAVAILABLE"
    assert len(client.ledger) == before


# --- seed_value_binding: qualified identifiers and required query parameters ----------------------------------------

def test_qualified_identifier_takes_the_unqualified_nouns_values_only_with_the_flag() -> None:
    assert qualified_index_keys("sharedViewUuid") == ["view_uuid"]
    assert qualified_index_keys("baseId") == [] and qualified_index_keys("withPartners") == []
    for flag in (False, True):
        idx = ValueIndex(seed_binding=flag)
        idx.add_body([{"uuid": "u-1", "title": "grid"}], context="views")
        assert ("u-1" in idx.candidates("sharedViewUuid")) is flag
        assert idx.candidates("view_uuid") == ["u-1"]  # the plain name matched before, and still does


COMMENT_SPEC = _spec({
    "/comments": {"get": {"parameters": [
        {"name": "model_id", "in": "query", "required": True, "schema": {"type": "string"}, "example": "ex-1"},
    ], "responses": _OK}},
})


def _comment_server(req: httpx.Request) -> httpx.Response:
    model = req.url.params.get("model_id")
    if model == "m-real":
        return httpx.Response(200, json=[])
    return httpx.Response(404, json={"error": "TABLE_NOT_FOUND"})


@pytest.mark.parametrize("flag", [False, True])
def test_required_query_prefers_observed_values_and_moves_past_a_404(flag: bool) -> None:
    client, _b = _client(COMMENT_SPEC, _comment_server)
    idx = ValueIndex(seed_binding=flag)
    idx.add_body([{"model_id": "m-real"}], context="columns")
    queries = QueryCarrier()
    ok = bind_required_query(
        client=client, openapi=COMMENT_SPEC, op=COMMENT_SPEC.get("GET", "/comments"), concrete_path="/comments",
        actor="alice", queries=queries, index=idx, next_probe_id=lambda t: f"t:{t}",
    )
    sent = [o.probe.query["model_id"] for o in client.ledger]
    if flag:
        assert ok and sent == ["m-real"] and queries.queries_for("GET /comments", "bob") == {"model_id": "m-real"}
    else:  # as before: the spec example first, and a 404 ends the binding
        assert not ok and sent == ["ex-1"]


def test_required_query_with_the_flag_never_repeats_a_value() -> None:
    client, _b = _client(COMMENT_SPEC, lambda _r: httpx.Response(404, json={}))
    ok = bind_required_query(
        client=client, openapi=COMMENT_SPEC, op=COMMENT_SPEC.get("GET", "/comments"), concrete_path="/comments",
        actor="alice", queries=QueryCarrier(), index=ValueIndex(seed_binding=True), next_probe_id=lambda t: t,
    )
    assert not ok and [o.probe.query["model_id"] for o in client.ledger] == ["ex-1", "a"]


# --- seed_value_binding: orphan routes ------------------------------------------------------------------------------

_MEMBER_BODY = _body({"email": {"type": "string", "format": "email"}, "role": {"type": "string"}})
BASE_SPEC = _spec({
    "/bases": {"get": {"responses": _OK},
               "post": {"requestBody": _body({"title": {"type": "string"}}), "responses": _OK}},
    "/bases/{baseId}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/bases/{baseId}/users": {"post": {"requestBody": _MEMBER_BODY, "responses": _OK}},
    "/bases/{baseId}/archive": {"post": {"responses": _OK}},
    "/bases/{baseId}/tables": {"post": {"requestBody": _body({"title": {"type": "string"}}), "responses": _OK}},
    "/jobs/{baseId}": {"post": {"responses": _OK}},
    "/items/{id}/run": {"post": {"responses": _OK}},
    "/listed/{baseId}": {"post": {"responses": _OK}},
    "/listed": {"get": {"responses": _OK}},
})


def test_orphan_routes_take_a_specific_identifier_outside_the_items_path_chain() -> None:
    found = {op.key for op in find_orphan_param_actions(BASE_SPEC, "/bases/{baseId}")}
    # under the item route: a sub-action; a listed chain: not an orphan; a generic {id}: never bound
    assert found == {"POST /jobs/{baseId}"}
    assert find_orphan_param_actions(BASE_SPEC, "/items/{id}") == []


def test_grant_actions_are_found_by_route_word_or_grantee_field() -> None:
    assert is_grant_action(BASE_SPEC.get("POST", "/bases/{baseId}/users"))  # body names an e-mail grantee
    assert not is_grant_action(BASE_SPEC.get("POST", "/bases/{baseId}/tables"))
    assert not is_grant_action(BASE_SPEC.get("POST", "/bases/{baseId}/archive"))
    share = _spec({"/docs/{id}/members": {"post": {"responses": _OK}}})
    assert is_grant_action(share.get("POST", "/docs/{id}/members"))


class _BaseLab:
    """Bases with members: a member may act on a base, anyone else is refused; the owner reads invitations."""

    def __init__(self) -> None:
        self.bases: dict[str, dict[str, Any]] = {
            "shared": {"owner": "alice", "members": {"alice", "bob"}, "invited": []},
            "b0": {"owner": "alice", "members": {"alice"}, "invited": []},
        }
        self.seq = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        actor, method, parts = _actor(req), req.method, [p for p in req.url.path.split("/") if p]
        if parts == ["bases"] and method == "POST":
            self.seq += 1
            bid = f"fx{self.seq}"
            self.bases[bid] = {"owner": actor, "members": {actor}, "invited": []}
            return httpx.Response(201, json={"id": bid, "title": "t"})
        if parts == ["bases"]:
            return httpx.Response(200, json=[{"id": b} for b, v in self.bases.items() if actor in v["members"]])
        base = self.bases.get(parts[1]) if len(parts) > 1 else None
        if base is None or actor not in base["members"]:
            return httpx.Response(403, json={"msg": "forbidden"})
        if len(parts) == 2 and method == "GET":
            return httpx.Response(200, json={"id": parts[1], "invited": list(base["invited"])})
        if len(parts) == 2 and method == "DELETE":
            del self.bases[parts[1]]
            return httpx.Response(200, json={})
        if parts[0] == "jobs":
            return httpx.Response(200, json=[{"id": "job-1", "base": parts[1]}])
        if parts[-1] == "users":
            email = json.loads(req.content or b"{}").get("email")
            if email in base["invited"]:
                return httpx.Response(400, json={"msg": "already invited"})
            base["invited"].append(email)
            return httpx.Response(200, json={"msg": "invited"})
        return httpx.Response(200, json={"archived": True})


def _member_run(grid_flags: dict[str, Any]) -> tuple[list[Any], list[Any], _BaseLab]:
    lab = _BaseLab()
    client, budget, pool, _f, executor, resolver = _stack(BASE_SPEC, lab.handler, limit=3000)
    b0 = Resource("b0", "alice", "/bases/{baseId}", "/bases/b0", "/bases", body={"id": "b0"})
    shared = Resource("shared", "alice", "/bases/{baseId}", "/bases/shared", "/bases", body={"id": "shared"})
    pool.add(b0)
    pool.add(shared)
    client.send(Probe("pre", "bob", "GET", "/bases/shared"))  # the read grid saw bob read the shared base
    cfg = SimpleNamespace(
        grid=SimpleNamespace(enable_write_delete=True, enable_lifecycle_revoke=False, max_write_fields=1,
                             coverage_first=True, hypothesis_scheduling=False, deep_grounding=True,
                             reference_creates=False, **grid_flags),
        safety=SimpleNamespace(protected_operations=()),
    )
    cases: list[Any] = []
    stage_mutation_grid(
        config=cfg, balanced_resources=[b0], client=client, openapi=BASE_SPEC, budget=budget,  # type: ignore[arg-type]
        deadline=Deadline(timeout_seconds=60.0), pool=pool, identity=executor.identity, priors=executor.priors,
        executor=executor, resolver=resolver, declared_channels=[], lifecycle_pairs={}, cases=cases,
    )
    return cases, [o.probe for o in client.ledger], lab


@pytest.mark.parametrize("flag", [False, True])
def test_orphan_route_is_measured_on_the_fixture_only_with_seed_value_binding(flag: bool) -> None:
    cases, probes, _lab = _member_run({"seed_value_binding": flag})
    jobs = [p for p in probes if p.path.startswith("/jobs/")]
    assert bool(jobs) is flag
    assert any(c.operation == "POST /jobs/{baseId}" for c in cases) is flag
    if flag:  # the owner's control and the tester's trials name a fresh fixture's id, never a seed
        assert {p.actor for p in jobs} == {"alice", "bob"}
        assert all(re.fullmatch(r"/jobs/fx\d+", p.path) for p in jobs)


# --- shared_parent_actions -------------------------------------------------------------------------------------------

def test_vary_grantee_values_tags_each_email_per_trial() -> None:
    body = {"email": "a@x.test", "role": "viewer", "list": ["b@y.test", "not mail@x"]}
    assert vary_grantee_values(body, 2) == {"email": "a+t2@x.test", "role": "viewer",
                                            "list": ["b+t2@y.test", "not mail@x"]}


@pytest.mark.parametrize("flag", [False, True])
def test_refused_sub_action_is_measured_again_on_a_seed_the_tester_reads(flag: bool) -> None:
    cases, probes, lab = _member_run({"shared_parent_actions": flag})
    shared_cases = [c for c in cases if c.case_id.endswith(":shared_parent")]
    invites = [p for p in probes if p.actor == "bob" and p.path.endswith("/users")]
    # on a fresh fixture bob has no standing: refused there either way
    assert any(re.fullmatch(r"/bases/fx\d+/users", p.path) for p in invites)
    on_shared = [p for p in invites if p.path == "/bases/shared/users"]
    assert bool(on_shared) is flag and bool(shared_cases) is flag
    if flag:
        (case,) = shared_cases
        assert case.operation == "POST /bases/{baseId}/users" and case.resource_id == "shared"
        assert case.measurements["primary_outcome"] == CellOutcome.SHOWN.value
        assert [p.body["email"].split("@")[0][-3:] for p in on_shared] == ["+t1", "+t2"]
        # only a grant-like sub-action goes to the shared seed: no state change, no other create; never a delete
        assert any(p.path.endswith("/tables") and p.actor == "bob" for p in probes)
        assert not any(p.path in ("/bases/shared/archive", "/bases/shared/tables") for p in probes)
        assert "shared" in lab.bases
    else:
        assert lab.bases["shared"]["invited"] == []


# --- scope_flag_channels ---------------------------------------------------------------------------------------------

THING_SPEC = _spec({
    "/things": {"get": {"parameters": [
        {"name": "shared", "in": "query", "schema": {"type": "boolean"}},
        {"name": "isArchived", "in": "query", "schema": {"type": "boolean"}},
        {"name": "size", "in": "query", "schema": {"type": "integer"}},
    ], "responses": _OK}},
    "/things/{id}": {"get": {"responses": _OK}},
    "/markers": {"get": {"parameters": [
        {"name": "withPartners", "in": "query", "schema": {"type": "boolean"}},
        {"name": "withExif", "in": "query", "schema": {"type": "boolean"}},
    ], "responses": _OK}},
    "/plain": {"get": {"parameters": [{"name": "isFavorite", "in": "query", "schema": {"type": "boolean"}}],
                       "responses": _OK}},
})


def test_scope_widening_flags_are_found_from_the_spec() -> None:
    assert scope_widening_params(THING_SPEC, THING_SPEC.get("GET", "/things")) == ["shared"]
    assert scope_widening_params(THING_SPEC, THING_SPEC.get("GET", "/markers")) == ["withPartners"]
    assert scope_widening_params(THING_SPEC, THING_SPEC.get("GET", "/plain")) == []
    assert is_scope_widening_flag("includeShared") and is_scope_widening_flag("withArchived")
    assert not is_scope_widening_flag("isArchived") and not is_scope_widening_flag("hasPartners")
    assert is_scope_widening_flag("extended", "Include shared objects")


def test_scope_flag_channel_lists_the_types_the_route_returned() -> None:
    pool = SeedPool()
    pool.add(Resource("t1", "alice", "/things/{id}", "/things/t1", "/things", body={"id": "t1"}))
    ledger = [Observation(probe=Probe("p", "alice", "GET", "/markers"), status_code=200,
                          body_text='[{"id": "t1", "lat": 1}]', body_json=[{"id": "t1", "lat": 1}],
                          content_type="application/json")]
    chans = scope_flag_channels(ledger, pool, THING_SPEC)
    assert [(c.path_template, c.query, c.resource_types) for c in chans] == [
        ("/markers", {"withPartners": "true"}, frozenset({"/things/{id}"}))
    ]
    assert scope_flag_channels([], pool, THING_SPEC) == []  # passive: only what a response showed


def _thing_server(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/things":
        mine = _actor(req) == "alice" or req.url.params.get("shared") == "true"
        return httpx.Response(200, json=[{"id": "t1", "name": "first"}] if mine else [])
    return httpx.Response(200, json={"id": "t1", "name": "first"})


@pytest.mark.parametrize("flag", [False, True])
def test_listing_omission_is_rechecked_with_the_scope_flags(flag: bool) -> None:
    client, _b, _p, _f, executor, _r = _stack(THING_SPEC, _thing_server)
    executor.scope_flags = flag
    res = Resource("t1", "alice", "/things/{id}", "/things/t1", "/things", body={"id": "t1", "name": "first"})
    m = executor.execute(Cell(ActorSlot.TESTER, Channel.LISTING.value, StateChange.DEFAULT, Action.READ),
                         resource=res, actor_name="bob")
    widened = [o for o in client.ledger if o.probe.query.get("shared") == "true"]
    if flag:  # bob may see the record once the listing is widened: no exclusion anchor
        assert m.outcome == CellOutcome.UNAVAILABLE and m.detail == "LISTING_OMITTED_SCOPE_FLAG"
        assert m.anchor is None and widened
    else:
        assert m.outcome == CellOutcome.WITHHELD and not widened
        assert m.anchor is not None and m.anchor.source == ScopeEvidenceSource.LISTING_EXCLUSION


def test_listing_omission_stays_an_exclusion_when_the_widened_listing_omits_it_too() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        mine = _actor(req) == "alice"
        if req.url.path == "/things":
            return httpx.Response(200, json=[{"id": "t1", "name": "first"}] if mine else [])
        return httpx.Response(200, json={"id": "t1"})

    client, _b, _p, _f, executor, _r = _stack(THING_SPEC, handler)
    executor.scope_flags = True
    res = Resource("t1", "alice", "/things/{id}", "/things/t1", "/things", body={"id": "t1", "name": "first"})
    m = executor.execute(Cell(ActorSlot.TESTER, Channel.LISTING.value, StateChange.DEFAULT, Action.READ),
                         resource=res, actor_name="bob")
    assert m.outcome == CellOutcome.WITHHELD and m.anchor is not None
    assert any(o.probe.query.get("shared") == "true" for o in client.ledger)
