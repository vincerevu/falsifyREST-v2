"""Hypothesis-directed scheduling (C), refusal-anchor seeking (A) and the coverage-case control reuse.

Neither technique decides a verdict: C only reorders the depth cases, A only adds genuine refusals to a case's
evidence and re-runs the unchanged adjudicator. The tests pin the scoring rule, the genuineness rule, the metrics in
the manifest and verdict neutrality on Mini-SynthLab.
"""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

import falsifyrest.pipeline as pipeline_mod
from falsifyrest.config import BudgetConfig, GridConfig, RunConfig, TargetConfig, load_config
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.predictions import UNKNOWN, predict
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.pipeline import run_scan
from falsifyrest.stages.anchor_seek import binding_verified, genuine_refusal
from falsifyrest.stages.hypothesis_scheduler import (
    ALLOW,
    REFUSE,
    HypothesisTracker,
    pick_directed,
    predict_access,
    relation_of,
    split_pairs,
)
from falsifyrest.stages.ownership import OwnershipReport
from falsifyrest.stages.read_grid import stage_read_grid
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.models import Actor, AuthConfig, CaseResult, Observation, Probe, Resource, Verdict
from tests.fixtures.draft_lab import DRAFT_LAB_SPEC, DraftLab
from tests.fixtures.mini_synthlab import MiniSynthLab
from tests.test_e2e_pipeline import _make_config

H = IntentHypothesis
_ALL_ON = {"hypothesis_scheduling": True, "anchor_seeking": True}


# ---------------------------------------------------------------- C: prediction table and scoring


def _actor(name: str, role: str = "member", tenant: str | None = "t1", anonymous: bool = False) -> Actor:
    return Actor(name=name, role=role, tenant=tenant, anonymous=anonymous)


def test_access_predictions_agree_with_the_sealed_grid_table() -> None:
    owner = _actor("o")
    slots = {
        ActorSlot.OUTSIDER: _actor("x", tenant="t2"),
        ActorSlot.LOWER_ROLE: _actor("l", role="viewer"),
        ActorSlot.ANONYMOUS: _actor("anonymous", anonymous=True),
    }
    for slot, actor in slots.items():
        cell = Cell(actor_slot=slot, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=Action.READ)
        for hyp in H:
            table = predict(cell, hyp, spec_requires_auth=False)
            ours = predict_access(hyp, relation_of(owner, actor), Action.READ, spec_requires_auth=False)
            if table != UNKNOWN and ours is not None:
                assert (ours == ALLOW) == (table == CellOutcome.SHOWN.value), (slot, hyp)


def test_score_counts_split_pairs_and_ties_keep_the_baseline_order() -> None:
    assert split_pairs([ALLOW, ALLOW, REFUSE, None]) == 2
    assert split_pairs([REFUSE, None]) == 0
    assert pick_directed([("a", 2), ("b", 3), ("c", 3)]) == "b"
    assert pick_directed([("a", 0), ("b", 0)]) is None


def test_a_measured_relation_splits_nothing_and_refusals_eliminate_allowed_intents() -> None:
    actors = {a.name: a for a in (_actor("o"), _actor("p1"), _actor("p2"), _actor("x", tenant="t2"))}
    tracker = HypothesisTracker(actors)
    kw = {"operation": "GET /a/{id}", "resource_id": "1", "owner": "o", "action": Action.READ,
          "spec_requires_auth": True}
    assert tracker.score(actor_name="p1", **kw) > 0
    case = CaseResult(
        case_id="grid:GET /a/{id}:1:p1", operation="GET /a/{id}", tester="p1", owner="o", resource_id="1",
        verdict=Verdict.SUPPORTED, reason="ACCESS_DENIED_BY_SERVER",
        measurements={"action": "READ", "spec_requires_auth": True,
                      "cells": ["TESTER:BY_ID:DEFAULT:READ:p1:WITHHELD"]},
    )
    tracker.observe([case])
    entry = tracker.objects[("GET /a/{id}", "1", "o")]
    assert H.TENANT_SHARED not in entry.alive and H.PUBLIC not in entry.alive
    assert H.OWNER_PRIVATE in entry.alive
    assert tracker.score(actor_name="p2", **kw) == 0  # same relation as p1: every alive intent predicts its refusal


def _seed(i: int) -> Resource:
    return Resource(resource_id=str(i), owner="owner", operation_path="/api/a/{id}", item_path=f"/api/a/{i}",
                    collection_path="/api/a", body={"id": i})


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.executor = SimpleNamespace(identity=SimpleNamespace(verify=lambda name: None))

    def resolve_case(self, *, resource: Resource, tester_name: str, **_: Any) -> list[Any]:
        self.calls.append(tester_name)
        return []


def _read_order(directed: bool) -> list[str]:
    from falsifyrest.substrate.openapi import OpenAPISpec

    ok = {"responses": {"200": {"description": "ok"}}}
    spec = OpenAPISpec({"openapi": "3.0.3", "info": {"title": "t", "version": "1"},
                        "security": [{"b": []}], "paths": {"/api/a": {"get": ok}, "/api/a/{id}": {"get": ok}}})
    actors = {a.name: a for a in (
        _actor("owner", role="admin"), _actor("lead", role="admin"), _actor("member"),
        _actor("other", tenant="t2"), _actor("anonymous", anonymous=True),
    )}
    rec = _Recorder()
    client = SimpleNamespace(actors=actors)
    stage_read_grid(
        balanced_resources=[_seed(1)], client=client, openapi=spec, budget=RequestBudget(limit=100),
        deadline=Deadline(timeout_seconds=None), queries=SimpleNamespace(), priors=SimpleNamespace(),
        resolver=rec, declared_channels=[], cases=[], breadth_first=True, hypothesis_scheduling=directed,
    )
    return rec.calls


def test_directed_depth_measures_every_pair_but_the_splitting_ones_first() -> None:
    baseline, directed = _read_order(False), _read_order(True)
    assert sorted(baseline) == sorted(directed)
    # After the breadth case (lead): the lower-ranked member splits {TENANT_SHARED, PUBLIC} from {ROLE_ENTITLED,
    # OWNER_PRIVATE} (4 pairs), the other tenant PUBLIC from three intents (3), and the anonymous caller nothing,
    # since the spec declares authentication and PUBLIC then predicts no anonymous read.
    assert directed[:3] == ["lead", "member", "other"]
    assert directed[-1] == "anonymous"
    assert directed != baseline


# ---------------------------------------------------------------- A: genuineness rule


def _obs(actor: str, path: str, status: int, body: Any = None, method: str = "GET") -> Observation:
    return Observation(
        probe=Probe(probe_id=f"{actor}{status}{path}", actor=actor, method=method, path=path),
        status_code=status, body_text=json.dumps(body) if body is not None else "", body_json=body,
    )


_OWNER_OK = _obs("o", "/d/7", 200, {"id": "7", "t": "x"})


def test_refusal_needs_the_owner_on_the_same_path_and_a_repeat() -> None:
    two = [_obs("t", "/d/7", 403), _obs("t", "/d/7", 403)]
    assert genuine_refusal([_OWNER_OK, *two], owner="o", actor="t", path="/d/7").genuine
    assert genuine_refusal(two, owner="o", actor="t", path="/d/7").reason == "NO_OWNER_2XX_ON_PATH"
    assert genuine_refusal([_OWNER_OK, two[0]], owner="o", actor="t", path="/d/7").reason == "REFUSAL_NOT_REPEATED"
    flaky = [_OWNER_OK, *two, _obs("t", "/d/7", 200, {"id": "7"})]
    assert genuine_refusal(flaky, owner="o", actor="t", path="/d/7").reason == "ACTOR_ALSO_ALLOWED"
    other_path = [_obs("o", "/d/8", 200, {"id": "8"}), *two]
    assert not genuine_refusal(other_path, owner="o", actor="t", path="/d/7").genuine


def test_a_not_found_counts_only_on_a_verified_binding() -> None:
    nf = [_obs("t", "/d/7", 404), _obs("t", "/d/7", 404)]
    assert genuine_refusal([_OWNER_OK, *nf], owner="o", actor="t", path="/d/7").genuine
    no_id = _obs("o", "/d/7", 200, {"title": "x"})
    check = genuine_refusal([no_id, *nf], owner="o", actor="t", path="/d/7")
    assert check.reason == "NOT_FOUND_WITHOUT_VERIFIED_BINDING"
    pool = SeedPool()
    pool.binding_fields["/d/{id}"] = "slug"
    # The route is addressed by slug: an id in the path is a wrong binding, whatever the owner's body says.
    assert not binding_verified("/d/7", owner_body={"id": "7", "slug": "s7"}, route="/d/{id}", pool=pool)
    assert binding_verified("/d/s7", owner_body={"id": "7", "slug": "s7"}, route="/d/{id}", pool=pool)
    forbidden = [_obs("t", "/d/7", 403), _obs("t", "/d/7", 403)]
    assert genuine_refusal([no_id, *forbidden], owner="o", actor="t", path="/d/7").genuine


# ---------------------------------------------------------------- A: Draft-Lab end to end


def _draft_config(tmp: Path, lab: DraftLab, **grid: Any) -> RunConfig:
    tmp.mkdir(parents=True, exist_ok=True)
    spec = tmp / "draft.json"
    spec.write_text(json.dumps(DRAFT_LAB_SPEC), encoding="utf-8")
    actors = tuple(Actor(n, role="member", auth=AuthConfig(type="bearer", static_value=t)) for n, t in lab.TOKENS.items())
    return RunConfig(
        target=TargetConfig(base_url="http://draft.local", openapi=spec, disposable=True),
        output_dir=tmp / "out", actors=(*actors, Actor("anonymous", role="ANONYMOUS", anonymous=True)),
        budget=BudgetConfig(max_requests=600, timeout_seconds=60.0), grid=GridConfig(max_cells_per_case=8, **grid),
    )


def _patch_verdicts(summary: Any) -> dict[str, Verdict]:
    return {c.tester: c.verdict for c in summary.cases if c.operation == "PATCH /api/drafts/{id}"}


def _manifest(summary: Any) -> dict[str, Any]:
    raw = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    return raw.get("metadata", raw)


@pytest.mark.parametrize("read_status", [403, 404])
def test_a_change_of_an_object_the_tester_cannot_read_is_anchored(tmp_path: Path, read_status: int) -> None:
    lab = DraftLab(read_status=read_status)
    off = run_scan(_draft_config(tmp_path / "off", DraftLab(read_status=read_status)),
                   transport=httpx.MockTransport(DraftLab(read_status=read_status).handler))
    assert set(_patch_verdicts(off).values()) == {Verdict.SUSPECTED}
    on = run_scan(_draft_config(tmp_path / "on", lab, anchor_seeking=True), transport=httpx.MockTransport(lab.handler))
    assert set(_patch_verdicts(on).values()) == {Verdict.VIOLATED}
    anchored = [c for c in on.cases if c.operation == "PATCH /api/drafts/{id}"]
    assert all(any(a.detail.startswith("Anchor seek") and a.operation == "GET /api/drafts/{id}" for a in c.anchors)
               for c in anchored)
    report = _manifest(on)["anchor_seeking"]
    assert report["probes"] == 0 and report["requests_spent"] == 0  # the read refusals were already in the ledger
    assert "GET /api/drafts/{id}" in report["bracketing"]["bracketed_operations"]


def test_anchor_seeking_probes_within_its_budget_share(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(pipeline_mod, "stage_read_grid", lambda **_: None)  # no read case left a refusal behind
    lab = DraftLab()
    on = run_scan(_draft_config(tmp_path, lab, anchor_seeking=True), transport=httpx.MockTransport(lab.handler))
    report = _manifest(on)["anchor_seeking"]
    assert report["probes"] >= 1 and 0 < report["requests_spent"] <= report["budget_cap"]
    assert set(_patch_verdicts(on).values()) == {Verdict.VIOLATED}


class _FlakyDraftLab(DraftLab):
    """Refuses the non-owner read once, then serves it: no genuine refusal exists."""

    def __init__(self) -> None:
        super().__init__()
        self.refused: set[str] = set()

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = self._caller(req)
        if user and req.method == "GET" and req.url.path.startswith("/api/drafts/"):
            draft = self.drafts.get(req.url.path.rsplit("/", 1)[-1])
            if draft and draft["owner"] != user["id"]:
                if user["id"] in self.refused:
                    return httpx.Response(200, json=draft)
                self.refused.add(user["id"])
                return httpx.Response(403, json={"error": "no access"})
        return super().handler(req)


def test_no_violation_comes_from_a_refusal_that_is_not_genuine(tmp_path: Path) -> None:
    off_lab, on_lab = _FlakyDraftLab(), _FlakyDraftLab()
    off = run_scan(_draft_config(tmp_path / "off", off_lab), transport=httpx.MockTransport(off_lab.handler))
    on = run_scan(_draft_config(tmp_path / "on", on_lab, anchor_seeking=True),
                  transport=httpx.MockTransport(on_lab.handler))
    assert _patch_verdicts(on) == _patch_verdicts(off)
    assert Verdict.VIOLATED not in _patch_verdicts(on).values()
    assert not _manifest(on)["anchor_seeking"]["anchored_cases"]


# ---------------------------------------------------------------- verdict neutrality and the coverage-case fix


def _violated(grid: GridConfig | None, out: Path, max_requests: int = 1000) -> tuple[set[tuple[str, str]], Any]:
    lab = MiniSynthLab()
    out.mkdir(parents=True, exist_ok=True)
    cfg = _make_config(out)
    cfg = dataclasses.replace(cfg, budget=BudgetConfig(max_requests=max_requests, timeout_seconds=120.0))
    if grid is not None:
        cfg = dataclasses.replace(cfg, grid=grid)
    summary = run_scan(cfg, transport=httpx.MockTransport(lab.handler))
    return {(f.operation, str(f.violation_basis)) for f in summary.findings if f.verdict == Verdict.VIOLATED}, summary


@pytest.mark.parametrize(
    "flags",
    [
        {"hypothesis_scheduling": True},
        {"anchor_seeking": True},
        {**_ALL_ON, "coverage_first": True},
        {**_ALL_ON, "coverage_first": True, "deep_grounding": True, "ownership_budget_share": 0.06},
    ],
)
def test_flags_on_keep_every_baseline_violation(tmp_path: Path, flags: dict[str, Any]) -> None:
    base, _ = _violated(None, tmp_path / "a")
    on, summary = _violated(GridConfig(max_cells_per_case=8, **flags), tmp_path / "b")
    assert base <= on
    for case in summary.cases:
        if case.verdict == Verdict.VIOLATED:
            for a in case.anchors:
                if a.detail.startswith("Anchor seek"):  # every anchor-seek anchor passed the genuineness rule
                    assert a.statuses and len(a.statuses) >= 2


def test_pre_grid_synthesis_spend_does_not_starve_the_grid(tmp_path: Path, monkeypatch: Any) -> None:
    """8% of the budget spent by a pre-grid synthesis stage: the pass caps move with it, the findings stay."""

    def spend(**kw: Any) -> tuple[OwnershipReport, list[Any]]:
        for i in range(80):
            kw["client"].send(Probe(f"pg:{i}", "alice", "GET", "/api/me", tag="identity"))
        return OwnershipReport(skipped="simulated"), []

    base, _ = _violated(None, tmp_path / "a")
    monkeypatch.setattr(pipeline_mod, "synthesize_ownership", spend)
    grid = GridConfig(max_cells_per_case=8, coverage_first=True, ownership_budget_share=0.08, **_ALL_ON)
    on, summary = _violated(grid, tmp_path / "b")
    assert base <= on
    assert _manifest(summary)["pre_grid_spent"] == 80


def test_role_lattice_finding_survives_coverage_first(tmp_path: Path) -> None:
    violated, summary = _violated(GridConfig(max_cells_per_case=8, coverage_first=True), tmp_path)
    assert ("GET /api/admin/audit", "ROLE_REFUSAL") in violated
    # The coverage case for the audit read reuses the owner's recorded 2xx instead of sending a control read.
    rows = [json.loads(line) for line in summary.output_paths["requests.jsonl"].read_text(encoding="utf-8").splitlines()]
    assert not [r for r in rows if r["path"] == "/api/admin/audit" and r["tag"] == "control"]


def test_manifest_reports_hypothesis_coverage_and_bracketing(tmp_path: Path) -> None:
    _, summary = _violated(GridConfig(max_cells_per_case=8, **_ALL_ON), tmp_path)
    meta = _manifest(summary)
    totals = meta["hypothesis_coverage"]["totals"]
    assert 0 < totals["resolved"] <= totals["objects"]
    assert totals["hypotheses_alive"] <= totals["hypotheses_initial"]
    assert meta["hypothesis_coverage"]["per_operation"]
    br = meta["anchor_seeking"]["bracketing"]
    assert 0 < br["bracketed"] <= br["operations_observed"]
    assert meta["effective_settings"]["grid"]["hypothesis_scheduling"] is True


def test_directed_depth_resolves_more_objects_under_a_tight_budget(tmp_path: Path) -> None:
    """Synthetic lab, 600 requests: the directed schedule resolves at least as many objects as rounds 0/1."""
    common = {"max_cells_per_case": 8, "coverage_first": True, "deep_grounding": True, "ownership_budget_share": 0.06}
    _, off = _violated(GridConfig(**common), tmp_path / "a", max_requests=600)
    _, on = _violated(GridConfig(**common, hypothesis_scheduling=True), tmp_path / "b", max_requests=600)
    assert (_manifest(on)["hypothesis_coverage"]["totals"]["resolved"]
            >= _manifest(off)["hypothesis_coverage"]["totals"]["resolved"])


def test_yaml_configs_turn_c_and_a_on_and_hand_built_ones_do_not(tmp_path: Path) -> None:
    (tmp_path / "o.json").write_text("{}")
    cfg = tmp_path / "c.yaml"
    cfg.write_text("target:\n  base_url: http://x\n  openapi: o.json\nactors:\n  - name: a\n    auth: {type: none}\n")
    g = load_config(cfg).grid
    assert g.hypothesis_scheduling and g.anchor_seeking and 0 < g.anchor_budget_share <= 0.1
    assert not GridConfig().hypothesis_scheduling and not GridConfig().anchor_seeking
