"""Per-mechanism switches inside deep grounding: ``GridConfig.sub_read_content``, ``deep_action_bodies``,
``owner_filters`` and ``reference_creates``. Each one off removes its own mechanism and nothing else; each one on
(the default) leaves the mechanism as it was. The synthetic setups are the ones ``test_casegen`` uses."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from falsifyrest import pipeline
from falsifyrest.config import GridConfig, load_config
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import Action, CellOutcome
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.stages.cross_parent import stage_cross_parent_and_fk_read
from falsifyrest.stages.mutation_grid import _MutationPass, stage_mutation_grid
from falsifyrest.substrate.budget import Deadline
from falsifyrest.substrate.models import Actor, AuthConfig, Resource
from tests.fixtures.bola_lab import BolaLab
from tests.test_casegen import (
    _OK,
    ACTION_SPEC,
    FILTER_SPEC,
    HAL_ACTION_SPEC,
    ITEM_SPEC,
    REF_SPEC,
    SWAP_SPEC,
    _client,
    _doc_server,
    _folder_server,
    _hal_board_server,
    _note_server,
    _obs,
    _org_server,
    _spec,
    _stack,
    _summary_res,
)
from tests.test_neutrality_bola import _BASE_GRID, FLAGS_ON, _config

FLAGS = ("sub_read_content", "deep_action_bodies", "owner_filters", "reference_creates")


# --- where the flags live -------------------------------------------------------------------------------------------

def test_flags_are_on_in_code_listed_by_load_config_and_can_be_replaced(tmp_path: Path) -> None:
    assert all(getattr(GridConfig(), f) is True for f in FLAGS)
    (tmp_path / "openapi.json").write_text("{}", encoding="utf-8")
    (tmp_path / "run.yaml").write_text(
        "target:\n  base_url: http://lab\n  openapi: openapi.json\nactors:\n  - name: alice\n  - name: bob\n",
        encoding="utf-8",
    )
    base = load_config(tmp_path / "run.yaml")
    # load_config sets each flag in code (its value is what a YAML run uses); the manifest lists it
    assert all(base.effective_settings()["grid"][f] is getattr(base.grid, f) for f in FLAGS)
    for flag in FLAGS:  # the way the ablation harness switches a flag: every other grid field stays
        value = not getattr(base.grid, flag)
        cfg = dataclasses.replace(base, grid=dataclasses.replace(base.grid, **{flag: value}))
        grid = cfg.effective_settings()["grid"]
        assert grid[flag] is value
        assert {k: v for k, v in grid.items() if k != flag} == {
            k: v for k, v in dataclasses.asdict(base.grid).items() if k != flag
        }


@pytest.mark.parametrize("off", [(), FLAGS], ids=["defaults", "all-four-off"])
def test_run_scan_hands_each_flag_to_its_mechanism_and_writes_it_to_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, off: tuple[str, ...]
) -> None:
    seen: dict[str, Any] = {"ref_creates": []}
    real_observer, real_fixtures = pipeline.EffectObserver, pipeline.FixtureManager
    real_cross, real_refs = pipeline.stage_cross_parent_and_fk_read, _MutationPass._reference_creates

    def observer(**kw: Any) -> Any:
        seen["observer"] = kw
        return real_observer(**kw)

    def fixtures(**kw: Any) -> Any:
        seen["fixtures"] = {k: kw[k] for k in ("deep_payloads", "deep_action_bodies")}
        return real_fixtures(**kw)

    def cross(**kw: Any) -> Any:
        seen["cross_parent"] = {k: kw[k] for k in ("multi_level", "owner_filters")}
        return real_cross(**kw)

    def refs(self: Any, resource: Resource) -> Any:
        out = real_refs(self, resource)
        seen["ref_creates"].append(len(out))
        return out

    monkeypatch.setattr(pipeline, "EffectObserver", observer)
    monkeypatch.setattr(pipeline, "FixtureManager", fixtures)
    monkeypatch.setattr(pipeline, "stage_cross_parent_and_fk_read", cross)
    monkeypatch.setattr(_MutationPass, "_reference_creates", refs)
    out = tmp_path / "scan"
    out.mkdir()
    grid = GridConfig(**_BASE_GRID, **FLAGS_ON, **{f: False for f in off})
    summary = pipeline.run_scan(_config(out, 2000, grid), transport=httpx.MockTransport(BolaLab().handler))

    on = {f: f not in off for f in FLAGS}
    assert seen["observer"] == {"sub_read_content": True, "sub_read_owner_control": on["sub_read_content"]}
    assert seen["fixtures"] == {"deep_payloads": True, "deep_action_bodies": on["deep_action_bodies"]}
    assert seen["cross_parent"] == {"multi_level": True, "owner_filters": on["owner_filters"]}
    assert seen["ref_creates"]  # the mutation pass planned its seeds
    assert any(seen["ref_creates"]) is on["reference_creates"]  # BOLA-Lab's POST /api/tasks references a project
    manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    assert {f: manifest["effective_settings"]["grid"][f] for f in FLAGS} == on


# --- sub_read_content (S1) ------------------------------------------------------------------------------------------

def _observer_trace(observer: EffectObserver) -> list[tuple[bool, str, str]]:
    """The reads of ``test_sub_read_content_seen_under_two_parents_is_not_object_specific``, as (effect, detail, fp)."""
    static = {"limits": {"max": 10}, "features": ["a", "b"]}
    acme = _summary_res("acme", "alice")
    out = []
    first = observer.observe_read(_obs("/orgs/acme/summary", static), expected_resource=acme)
    out.append(first)
    out.append(observer.observe_read(_obs("/orgs/globex/summary", static, "bob"),
                                     expected_resource=_summary_res("globex", "bob")))
    out.append(observer.observe_read(_obs("/orgs/acme/summary", static, "bob"), expected_resource=acme,
                                     control_fingerprint=first.fingerprint))
    out.append(observer.observe_read(_obs("/orgs/acme/summary", {"repos": 2}), expected_resource=acme))
    return [(r.has_effect, r.detail, r.fingerprint) for r in out]


def test_sub_read_content_off_drops_the_content_owner_control_and_keeps_the_qualified_name_match() -> None:
    off = EffectObserver(sub_read_content=True, sub_read_owner_control=False)
    trace = _observer_trace(off)
    assert all(not effect and detail == "RESOURCE_NOT_FOUND_IN_BODY" for effect, detail, _fp in trace)
    assert trace == _observer_trace(EffectObserver())  # as without deep grounding
    assert off.sub_read_parents_seen("/orgs/{ref}/summary") == 0  # the static-content guard never ran
    # the qualified-name match (b344b1c) shares the observer's deep flag and stays on
    res = Resource("web", "alice", "/orgs/{o}/repos/{r}", "/orgs/acme/repos/web", "/orgs/acme/repos",
                   parent_id="acme", parent_path="/orgs/acme")
    assert off.observe_read(_obs("/orgs/acme/repos/web", {"id": 9, "name": "acme/web"}), expected_resource=res).has_effect


def test_sub_read_content_on_is_the_observer_the_existing_tests_build() -> None:
    on = _observer_trace(EffectObserver(sub_read_content=True, sub_read_owner_control=True))
    assert on == _observer_trace(EffectObserver(sub_read_content=True))
    # the static content, seen under a second parent, is no evidence there or under the first; per-parent content is
    assert [d for _e, d, _f in on] == ["SUB_READ_CONTENT", "SUB_READ_CONTENT_NOT_SPECIFIC",
                                       "SUB_READ_CONTENT_NOT_SPECIFIC", "SUB_READ_CONTENT"]


SUMMARY_SPEC = _spec({
    "/orgs": {"get": {"responses": _OK}},
    "/orgs/{ref}": {"get": {"responses": _OK}},
    "/orgs/{ref}/summary": {"get": {"responses": _OK}},
})


@pytest.mark.parametrize("flag", [False, True])
def test_sub_read_case_follows_sub_read_content(flag: bool) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"repos": len(req.url.path.split("/")[2])})  # per-parent content

    client, _b, pool, _f, executor, resolver = _stack(SUMMARY_SPEC, handler)
    executor.observer.sub_read_owner_control = flag
    pool.add(Resource("acme", "alice", "/orgs/{ref}", "/orgs/acme", "/orgs", body={"name": "acme"}))
    pool.add(Resource("globex1", "bob", "/orgs/{ref}", "/orgs/globex1", "/orgs", body={"name": "globex1"}))
    evs = resolver.resolve_case(resource=_summary_res("acme", "alice"), tester_name="bob", action=Action.READ)
    reference_read = any(o.probe.path == "/orgs/globex1/summary" for o in client.ledger)
    if flag:  # as in test_sub_read_case_reads_a_reference_parent_and_drops_static_content
        assert evs[0].primary_outcome == CellOutcome.SHOWN and reference_read
    else:
        assert evs[0].primary_outcome != CellOutcome.SHOWN and not reference_read


# --- deep_action_bodies (M2 and its HAL fill) -----------------------------------------------------------------------

def _note_action(suffix: str, action_bodies: bool) -> tuple[list[Any], list[Any]]:
    folders = {"alice": {"f-alice"}, "bob": {"f-bob", "f-alice"}}
    client, _b, pool, fixtures, executor, _r = _stack(ACTION_SPEC, _note_server(folders), deep=True)
    fixtures.deep_action_bodies = action_bodies
    pool.record_container_id("/folders", "bob", "f-bob")
    pool.record_container_id("/folders", "alice", "f-alice")
    res = Resource("n0", "alice", "/notes/{id}", "/notes/n0", "/notes", body={"title": "seed"})
    executor.execute_post_action(resource=res, actor_name="bob",
                                 action_op=ACTION_SPEC.get("POST", f"/notes/{{id}}/{suffix}"))
    acts = [o for o in client.ledger if o.probe.method == "POST" and o.probe.path.endswith(f"/{suffix}")]
    return [o for o in acts if o.probe.actor == "alice"], [o for o in acts if o.probe.actor == "bob"]


@pytest.mark.parametrize("suffix", ["move", "cover"])
def test_deep_action_bodies_off_sends_the_generated_action_body(suffix: str) -> None:
    controls, testers = _note_action(suffix, False)
    # as without deep payloads: a made-up folder, a JSON body for an upload; the owner's action fails
    assert controls and all(o.status_code >= 400 for o in controls)
    assert not testers
    assert not any(o.probe.files for o in controls)


def test_deep_action_bodies_on_sends_the_owners_references_and_the_upload() -> None:
    for suffix in ("move", "cover"):
        controls, testers = _note_action(suffix, True)
        assert any(o.status_code == 200 for o in controls) and testers
    controls, testers = _note_action("move", True)
    assert all(o.probe.body == {"folderId": "f-alice"} for o in controls + testers)
    assert all(o.probe.files for o in _note_action("cover", True)[1])


@pytest.mark.parametrize("flag", [False, True])
def test_hal_blank_attribute_fill_on_a_sub_action_follows_deep_action_bodies(flag: bool) -> None:
    client, _b, _p, fixtures, executor, _r = _stack(HAL_ACTION_SPEC, _hal_board_server(), deep=True)
    fixtures.deep_action_bodies = flag
    res = Resource("b0", "alice", "/boards/{id}", "/boards/b0", "/boards", body={"title": "seed"})
    executor.execute_post_action(resource=res, actor_name="bob",
                                 action_op=HAL_ACTION_SPEC.get("POST", "/boards/{id}/rename"))
    ctrl = [o for o in client.ledger if o.probe.actor == "alice" and o.probe.path.endswith("/rename")]
    assert any(o.status_code == 200 for o in ctrl) is flag


def test_deep_action_bodies_off_leaves_deep_create_fixtures_alone() -> None:
    seen: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content or b"{}")
        seen.append(body)
        if body.get("placeId") not in ("p-alice",) or body.get("labelIds", ["l-alice"]) != ["l-alice"]:
            return httpx.Response(500, json={"error": "Unknown Error"})
        return httpx.Response(201, json={"id": "it-1", **body})

    results = {}
    for flag in (False, True):
        seen.clear()
        client, _budget = _client(ITEM_SPEC, handler)
        pool = SeedPool()
        fm = FixtureManager(client=client, openapi=ITEM_SPEC, seed_pool=pool, queries=QueryCarrier(),
                            deep_payloads=True, deep_action_bodies=flag)
        pool.record_container_id("/places", "bob", "p-bob")
        pool.record_container_id("/places", "alice", "p-alice")
        pool.record_container_id("/labels", "alice", "l-alice")
        fx = fm.create_fixture(owner="alice", collection_path="/items")
        assert fx is not None and fx.resource.owner == "alice"
        results[flag] = [dict(b) for b in seen]
    assert results[False] == results[True]
    assert results[False][-1]["placeId"] == "p-alice"


# --- owner_filters (M7) ---------------------------------------------------------------------------------------------

def _owner_filter_cases(flag: bool) -> tuple[list[Any], list[Any]]:
    client, budget, pool, _f, executor, _r = _stack(FILTER_SPEC, _doc_server())
    executor.identity.verify = lambda name: SimpleNamespace(  # type: ignore[method-assign]
        principal={"alice": "7", "bob": "8"}[name], unique_values=())
    pool.add(Resource("d1", "alice", "/docs/{id}", "/docs/d1", "/docs", body={"id": "d1", "owner_id": 7}))
    pool.add(Resource("d2", "bob", "/docs/{id}", "/docs/d2", "/docs", body={"id": "d2", "owner_id": 8}))
    cases: list[Any] = []
    stage_cross_parent_and_fk_read(client=client, openapi=FILTER_SPEC, budget=budget,
                                   deadline=Deadline(timeout_seconds=60.0), pool=pool, executor=executor,
                                   priors=executor.priors, cases=cases, reference_ids=True, multi_level=True,
                                   owner_filters=flag)
    return cases, [o.probe for o in client.ledger if o.probe.probe_id.startswith("ofilt_")]


def test_owner_filters_off_sends_no_owner_filter_read() -> None:
    cases, probes = _owner_filter_cases(False)
    assert not cases and not probes


def test_owner_filters_on_points_the_filter_at_another_owner() -> None:
    cases, probes = _owner_filter_cases(True)
    assert {c.case_id for c in cases} == {"qfk:GET /docs:owner_id:d1:bob", "qfk:GET /docs:owner_id:d2:alice"}
    assert probes


@pytest.mark.parametrize("flag", [False, True])
def test_owner_filters_off_keeps_the_multi_level_swap(flag: bool) -> None:
    tenants = {"alice": "t1", "bob": "t2", "padm": "t2"}
    client, budget, pool, _f, executor, _r = _stack(SWAP_SPEC, _org_server(), ("alice", "bob", "padm"),
                                                    tenants=tenants)
    client.actors["padm"] = Actor(name="padm", role="PROJECTADMIN", tenant="t2", auth=AuthConfig(type="none"))
    for rid, owner, org in (("o1", "alice", "o1"), ("o2", "bob", "o2")):
        pool.add(Resource(rid, owner, "/orgs/{org}", f"/orgs/{org}", "/orgs", body={"id": rid}))
    for rid, owner, org in (("t1x", "alice", "o1"), ("t2x", "bob", "o2")):
        pool.add(Resource(rid, owner, "/orgs/{org}/teams/{team}", f"/orgs/{org}/teams/{rid}", f"/orgs/{org}/teams",
                          body={"id": rid}, parent_id=org, parent_path=f"/orgs/{org}"))
    pool.add(Resource("d1", "alice", "/orgs/{org}/teams/{team}/docs/{doc}", "/orgs/o1/teams/t1x/docs/d1",
                      "/orgs/o1/teams/t1x/docs", body={"id": "d1"}, parent_id="t1x", parent_path="/orgs/o1/teams/t1x"))
    cases: list[Any] = []
    stage_cross_parent_and_fk_read(client=client, openapi=SWAP_SPEC, budget=budget,
                                   deadline=Deadline(timeout_seconds=60.0), pool=pool, executor=executor,
                                   priors=executor.priors, cases=cases, reference_ids=True, multi_level=True,
                                   owner_filters=flag)
    assert {c.case_id for c in cases} == {
        f"swap:GET /orgs/{{org}}/teams/{{team}}/docs/{{doc}}:d1:{t}:L1" for t in ("bob", "padm")
    }


# --- reference_creates (M3) -----------------------------------------------------------------------------------------

def _reference_create_run(grid_flags: dict[str, Any]) -> tuple[list[Any], list[Any]]:
    tenants = {"alice": "t1", "carol": "t1", "bob": "t2"}
    client, budget, pool, _f, executor, resolver = _stack(
        REF_SPEC, _folder_server(tenants), ("alice", "carol", "bob"), tenants=tenants, limit=2000
    )
    folder = Resource("f1", "alice", "/folders/{id}", "/folders/f1", "/folders", body={"id": "f1"}, tenant="t1")
    pool.add(folder)
    pool.add(Resource("f3", "bob", "/folders/{id}", "/folders/f3", "/folders", body={"id": "f3"}, tenant="t2"))
    cfg = SimpleNamespace(
        grid=SimpleNamespace(enable_write_delete=True, enable_lifecycle_revoke=False, max_write_fields=1,
                             coverage_first=True, hypothesis_scheduling=False, deep_grounding=True, **grid_flags),
        safety=SimpleNamespace(protected_operations=()),
    )
    cases: list[Any] = []
    stage_mutation_grid(
        config=cfg, balanced_resources=[folder], client=client, openapi=REF_SPEC, budget=budget,  # type: ignore[arg-type]
        deadline=Deadline(timeout_seconds=60.0), pool=pool, identity=executor.identity, priors=executor.priors,
        executor=executor, resolver=resolver, declared_channels=[], lifecycle_pairs={}, cases=cases,
    )
    return [c for c in cases if c.operation == "POST /notes"], [o.probe for o in client.ledger if o.probe.method == "POST"]


def test_reference_creates_off_sends_no_create() -> None:
    found, posts = _reference_create_run({"reference_creates": False})
    assert not found and not posts


def test_reference_creates_on_is_the_same_as_a_grid_without_the_field() -> None:
    def view(run: tuple[list[Any], list[Any]]) -> Any:
        found, posts = run
        return ({(c.case_id, c.tester, c.measurements["primary_outcome"]) for c in found},
                [(p.actor, p.path, p.body) for p in posts])

    on = _reference_create_run({"reference_creates": True})
    assert view(on) == view(_reference_create_run({}))  # the grid test_casegen builds has no such field
    by_tester = {c.tester: c for c in on[0]}
    assert set(by_tester) == {"carol", "bob"}
    assert by_tester["bob"].measurements["primary_outcome"] == "WITHHELD"
    assert by_tester["carol"].measurements["primary_outcome"] == "SHOWN"
