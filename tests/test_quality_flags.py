"""Quality-round switches: the anchor-object rule (P1), the 404 rule, stage object identity, the side-effect
safeguards and the graceful deadline. Each is off for a hand-built ``GridConfig`` and on in ``load_config``; every
test checks both settings. The setups are synthetic and name no real application."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from falsifyrest import pipeline
from falsifyrest.config import GridConfig, load_config
from falsifyrest.global_oracles.object_exposure import analyze_object_exposure, not_found_existence_proven
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.safety import global_config_operations
from falsifyrest.stages.anchor_seek import genuine_refusal
from falsifyrest.stages.cross_parent import obs_shares_content, obs_shares_values, per_parent_keys
from falsifyrest.stages.fk_injection import resolve_fk_parent_resources, stems_related
from falsifyrest.substrate.budget import Deadline, DeadlineExpiredError, SoftDeadline, SoftDeadlineReached
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import (
    Anchor,
    Observation,
    Probe,
    Resource,
    ScopeEvidenceSource,
    Verdict,
    access_signature,
)
from falsifyrest.verdict.adjudicator import adjudicate_grid_evidence, anchor_on_treated_object
from tests.fixtures.bola_lab import BolaLab
from tests.test_casegen import _OK, _body, _spec, _stack
from tests.test_neutrality_bola import _BASE_GRID, FLAGS_ON, _config
from tests.test_object_exposure import ACTORS as EXPOSURE_ACTORS
from tests.test_object_exposure import BODY as EXPOSURE_BODY
from tests.test_object_exposure import TASK as EXPOSURE_TASK
from tests.test_object_exposure import _obs as _exposure_obs

QUALITY_FLAGS = (
    "fp_not_found_needs_existence",
    "safe_global_config",
    "safe_dedicated_fixtures",
    "graceful_deadline",
)
CHOSEN_FP_ON = ("fp_ids_by_collection", "fp_noauth_same_query", "fp_noauth_observed_refusal", "fp_skip_public_objects")
CHOSEN_FP_OFF = (
    "fp_default_security_prior",
    "fp_cross_route_reads_suspected",
    "fp_anchor_same_object",
    "fp_stage_object_identity",
)


def _write_run_yaml(tmp_path: Path) -> Path:
    (tmp_path / "openapi.json").write_text("{}", encoding="utf-8")
    (tmp_path / "run.yaml").write_text(
        "target:\n  base_url: http://lab\n  openapi: openapi.json\nactors:\n  - name: alice\n  - name: bob\n",
        encoding="utf-8",
    )
    return tmp_path / "run.yaml"


# --- where the flags live -------------------------------------------------------------------------------------------

def test_quality_flags_are_off_in_code_and_on_in_load_config(tmp_path: Path) -> None:
    code = GridConfig()
    assert all(getattr(code, f) is False for f in QUALITY_FLAGS + CHOSEN_FP_ON + CHOSEN_FP_OFF)
    assert 0.5 < code.soft_deadline_fraction < 1.0
    grid = load_config(_write_run_yaml(tmp_path)).effective_settings()["grid"]
    assert all(grid[f] is True for f in QUALITY_FLAGS + CHOSEN_FP_ON)
    assert all(grid[f] is False for f in CHOSEN_FP_OFF)


def test_each_flag_can_be_switched_off_for_an_ablation(tmp_path: Path) -> None:
    base = load_config(_write_run_yaml(tmp_path))
    for flag in QUALITY_FLAGS + CHOSEN_FP_ON:
        off = dataclasses.replace(base, grid=dataclasses.replace(base.grid, **{flag: False}))
        settings = off.effective_settings()["grid"]
        assert settings[flag] is False
        assert all(settings[f] is True for f in QUALITY_FLAGS + CHOSEN_FP_ON if f != flag)


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_run_scan_records_the_flags_and_keeps_bola_findings(tmp_path: Path, on: bool) -> None:
    lab = BolaLab()
    grid = GridConfig(**_BASE_GRID, **FLAGS_ON, **{f: on for f in QUALITY_FLAGS})
    summary = pipeline.run_scan(_config(tmp_path, 1500, grid), transport=httpx.MockTransport(lab.handler))
    manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    md = manifest.get("metadata", manifest)
    assert {f: md["effective_settings"]["grid"][f] for f in QUALITY_FLAGS} == {f: on for f in QUALITY_FLAGS}
    assert ("deadline_control" in md) is on
    assert ("never_probed_global_config" in md) is on
    # BolaLab's objects all carry the same protection: P1 sends no case of it to review.
    assert not [c for c in summary.cases if c.reason == "ANCHOR_OBJECT_MISMATCH"]
    assert any(c.verdict == Verdict.VIOLATED for c in summary.cases)


# --- P1: anchor-object mismatch ---------------------------------------------------------------------------------

SEED = Resource("8", "alice", "/notes/{id}", "/notes/8", "/notes", body={"id": 8, "title": "t", "private": True})


def _write_evidence(*, treated_private: bool | None, record: bool = True) -> GridEvidence:
    write_cell = Cell(ActorSlot.TESTER, Channel.BY_ID.value, StateChange.DEFAULT, Action.WRITE)
    read_cell = Cell(ActorSlot.TESTER, Channel.BY_ID.value, StateChange.DEFAULT, Action.READ)
    fixture_body: dict[str, Any] = {"id": 15, "title": "t"}
    if treated_private is not None:
        fixture_body["private"] = treated_private
    primary = CellMeasurement(write_cell, "bob", CellOutcome.SHOWN, statuses=(200, 200))
    anchor = Anchor("SERVER_REFUSAL", ScopeEvidenceSource.SERVER_REFUSAL, "GET /notes/{id}", "bob", (403, 403))
    refusal = CellMeasurement(read_cell, "bob", CellOutcome.WITHHELD, anchor=anchor, statuses=(403, 403))
    if record:
        primary = dataclasses.replace(primary, instances=("/notes/15",),
                                      instance_access={"/notes/15": access_signature(fixture_body, "alice")})
        refusal = dataclasses.replace(refusal, instances=("/notes/8",),
                                      instance_access={"/notes/8": access_signature(SEED.body, "alice")})
    return GridEvidence(
        case_id="grid:PATCH /notes/{id}:8:bob", operation="PATCH /notes/{id}", resource=SEED, tester="bob",
        action=Action.WRITE, primary_outcome=CellOutcome.SHOWN, primary_statuses=(200, 200), same_tenant=False,
        relevant_actors=frozenset({"bob"}), measurements=[primary, refusal], anchors=[anchor],
    )


def test_p1_refusal_of_a_sibling_with_other_protection_is_suspected() -> None:
    ev = _write_evidence(treated_private=False)
    assert not anchor_on_treated_object(ev, ev.anchors[0])
    case = adjudicate_grid_evidence(ev)
    assert (case.verdict, case.reason) == (Verdict.SUSPECTED, "ANCHOR_OBJECT_MISMATCH")
    assert case.anchors == ev.anchors


def test_p1_sibling_with_the_same_protection_keeps_the_anchor() -> None:
    assert adjudicate_grid_evidence(_write_evidence(treated_private=True)).verdict == Verdict.VIOLATED
    # a field only one copy carries says nothing about the other
    assert adjudicate_grid_evidence(_write_evidence(treated_private=None)).verdict == Verdict.VIOLATED


def test_p1_off_or_unrecorded_objects_leave_the_verdict_unchanged() -> None:
    case = adjudicate_grid_evidence(_write_evidence(treated_private=False, record=False))
    assert (case.verdict, case.reason) == (Verdict.VIOLATED, "REFUSAL_ANCHORED_SCOPE_VIOLATION")


def test_p1_same_object_and_public_sibling() -> None:
    ev = _write_evidence(treated_private=True)
    same = dataclasses.replace(ev.measurements[1], instances=("/notes/15",))
    assert anchor_on_treated_object(dataclasses.replace(ev, measurements=[ev.measurements[0], same]), ev.anchors[0])
    public = dataclasses.replace(
        ev.measurements[0],
        instance_access={"/notes/15": access_signature({"id": 15, "private": True, "is_public": True}, "alice")},
    )
    assert not anchor_on_treated_object(dataclasses.replace(ev, measurements=[public, ev.measurements[1]]),
                                        ev.anchors[0])
    other_owner = dataclasses.replace(
        ev.measurements[0], instance_access={"/notes/15": access_signature({"private": True}, "carol")}
    )
    assert not anchor_on_treated_object(dataclasses.replace(ev, measurements=[other_owner, ev.measurements[1]]),
                                        ev.anchors[0])


class _NotesLab:
    """Notes with a ``private`` flag: a private note is its owner's alone, other notes any user may read and change.
    The seeded note is private; a note created through the API is not."""

    def __init__(self) -> None:
        self.notes: dict[int, dict[str, Any]] = {8: {"id": 8, "title": "seed", "owner": "alice", "private": True}}
        self.next_id = 20

    def handler(self, request: httpx.Request) -> httpx.Response:
        actor = request.headers.get("x-actor", "")
        parts = [p for p in request.url.path.split("/") if p]
        if parts == ["notes"]:
            if request.method == "POST":
                body = json.loads(request.content or b"{}")
                note = {"id": self.next_id, "title": body.get("title", "n"), "owner": actor, "private": False}
                self.notes[self.next_id] = note
                self.next_id += 1
                return httpx.Response(201, json=note)
            visible = [n for n in self.notes.values() if n["owner"] == actor or not n["private"]]
            return httpx.Response(200, json=visible)
        note = self.notes.get(int(parts[1])) if len(parts) == 2 and parts[1].isdigit() else None
        if note is None:
            return httpx.Response(404, json={"detail": "not found"})
        if note["private"] and note["owner"] != actor:
            return httpx.Response(403, json={"detail": "forbidden"})
        if request.method == "DELETE":
            del self.notes[note["id"]]
            return httpx.Response(204)
        if request.method == "PATCH":
            note.update({k: v for k, v in json.loads(request.content or b"{}").items() if k == "title"})
        return httpx.Response(200, json=note)


_NOTES_SPEC = {
    "/notes": {"get": {"responses": _OK},
               "post": {"requestBody": _body({"title": {"type": "string"}}), "responses": _OK}},
    "/notes/{id}": {
        "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
        "get": {"responses": _OK},
        "patch": {"requestBody": _body({"title": {"type": "string"}}), "responses": _OK},
        "delete": {"responses": _OK},
    },
}


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_p1_executor_records_objects_only_when_on(on: bool) -> None:
    lab = _NotesLab()
    _client, _budget, _pool, _fixtures, executor, resolver = _stack(_spec(_NOTES_SPEC), lab.handler)
    executor.anchor_same_object = on
    seed = Resource("8", "alice", "/notes/{id}", "/notes/8", "/notes", body=dict(lab.notes[8]))
    ev = resolver.resolve_case(resource=seed, tester_name="bob", action=Action.WRITE)[0]
    assert ev.primary_outcome == CellOutcome.SHOWN
    assert bool(ev.measurements[0].instances) is on
    assert "/notes/8" not in ev.measurements[0].instances
    case = adjudicate_grid_evidence(ev)
    if on:
        assert case.verdict != Verdict.VIOLATED
    else:
        assert case.verdict == Verdict.VIOLATED


# --- 404 rule ----------------------------------------------------------------------------------------------------

def _exposure_ledger(*, owner_read_near: bool, status: int = 404) -> list[Observation]:
    other = {"id": 9, "title": "Bob task", "related": [EXPOSURE_BODY]}
    owner_read = _exposure_obs("alice", "/tasks/7", 200, EXPOSURE_BODY, "GET /tasks/{id}")
    filler = [_exposure_obs("alice", f"/tasks/{100 + i}", 200, {"id": 100 + i}, "GET /tasks/{id}") for i in range(30)]
    refusals = [_exposure_obs("bob", "/tasks/7", status, {"detail": "nf"}, "GET /tasks/{id}") for _ in range(2)]
    head = [owner_read, *refusals] if owner_read_near else [owner_read, *filler, *refusals]
    return [
        *head,
        _exposure_obs("bob", "/tasks/9", 200, other, "GET /tasks/{id}"),
        _exposure_obs("bob", "/search", 200, [other], "GET /search"),
        _exposure_obs("bob", "/search", 200, [other], "GET /search"),
    ]


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_404_refusal_needs_proof_of_existence_close_by(on: bool) -> None:
    def events(ledger: list[Observation]) -> int:
        return len(analyze_object_exposure(observations=ledger, actors=EXPOSURE_ACTORS, seeds=[EXPOSURE_TASK],
                                           not_found_proof=on))
    assert events(_exposure_ledger(owner_read_near=True)) == 1
    assert events(_exposure_ledger(owner_read_near=False)) == (0 if on else 1)
    # a 403 is a refusal whatever the distance
    assert events(_exposure_ledger(owner_read_near=False, status=403)) == 1


def test_not_found_existence_proven_rejects_a_delete_in_between() -> None:
    read = _exposure_obs("alice", "/tasks/7", 200, EXPOSURE_BODY, "GET /tasks/{id}")
    gone = Observation(probe=Probe("d", "alice", "DELETE", "/tasks/7"), status_code=204, body_text="",
                       body_json=None, content_type="", operation_key="DELETE /tasks/{id}")
    nf = _exposure_obs("bob", "/tasks/7", 404, {"detail": "nf"}, "GET /tasks/{id}")
    assert not_found_existence_proven([read, nf], 1)
    assert not not_found_existence_proven([read, gone, nf], 2)
    assert not not_found_existence_proven([nf], 0)


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_anchor_seek_404_needs_existence(on: bool) -> None:
    owner = _exposure_obs("alice", "/tasks/7", 200, EXPOSURE_BODY, "GET /tasks/{id}")
    filler = [_exposure_obs("carol", f"/x/{i}", 200, {"id": i}, "GET /x/{id}") for i in range(30)]
    nf = [_exposure_obs("bob", "/tasks/7", 404, {"detail": "nf"}, "GET /tasks/{id}") for _ in range(2)]
    near = genuine_refusal([owner, *nf], owner="alice", actor="bob", path="/tasks/7", not_found_proof=on)
    far = genuine_refusal([owner, *filler, *nf], owner="alice", actor="bob", path="/tasks/7", not_found_proof=on)
    assert near.genuine
    assert far.genuine is (not on)
    if on:
        assert far.reason == "NOT_FOUND_EXISTENCE_UNPROVEN"


# --- stage object identity ---------------------------------------------------------------------------------------

def test_swap_content_compares_values_not_keys() -> None:
    ctrl, treat = {"enable_flag_setting": "false"}, {"enable_flag_setting": "false"}
    assert obs_shares_content(ctrl, treat, anchor_id="enable_flag_setting")  # off: the echoed key matches
    assert not obs_shares_values(ctrl, treat, anchor_id="enable_flag_setting")  # on: a key is no content
    assert obs_shares_values({"name": "quarterly-report-2"}, {"x": {"name": "quarterly-report-2"}})
    assert obs_shares_values({}, {"id": "abc-123"}, anchor_id="abc-123")


def test_per_parent_keys() -> None:
    op = "/groups/{g}/meta/{name}"
    seeds = [Resource("color", "admin", op, f"/groups/{g}/meta/color", f"/groups/{g}/meta", parent_id=g)
             for g in ("a", "b")]
    seeds.append(Resource("n-1", "admin", op, "/groups/a/meta/n-1", "/groups/a/meta", parent_id="a"))
    assert per_parent_keys(seeds) == {(op, "color")}


class _Fixtures:
    def __init__(self) -> None:
        self._param_producers: dict[Any, Any] = {}


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_fk_fallback_matches_ids_only_in_a_fitting_collection(on: bool) -> None:
    pool = SeedPool()
    pool.add(Resource("1", "root", "/api/access-key/{id}/", "/api/access-key/1/", "/api/access-key/"))
    pool.add(Resource("1", "root", "/api/shopping-list-item/{id}/", "/api/shopping-list-item/1/",
                      "/api/shopping-list-item/"))
    pool.add(Resource("5", "root", "/api/entry/{id}/", "/api/entry/5/", "/api/entry/",
                      body={"id": 5, "list_item": 1, "list_item_data": {"id": 1}}))
    pool.nested_field_id = lambda col, field: "1"  # type: ignore[method-assign]
    parents = resolve_fk_parent_resources(col_path="/api/entry", op_key="PATCH /api/entry/{id}/", fk_field="list_item",
                                          pool=pool, fixtures=_Fixtures(), typed_fallback=on)  # type: ignore[arg-type]
    cols = {p.collection_path for p in parents}
    assert cols == ({"/api/shopping-list-item/"} if on else {"/api/access-key/"})
    assert stems_related("listitem", "shoppinglistitem") and not stems_related("listitem", "accesskey")


def test_fk_fallback_keeps_a_reference_to_the_same_collection() -> None:
    pool = SeedPool()
    pool.add(Resource("9", "root", "/api/folder/{id}/", "/api/folder/9/", "/api/folder/"))
    pool.nested_field_id = lambda col, field: "9"  # type: ignore[method-assign]
    parents = resolve_fk_parent_resources(col_path="/api/folder", op_key="POST /api/folder/", fk_field="parentId",
                                          pool=pool, fixtures=_Fixtures(), typed_fallback=True)  # type: ignore[arg-type]
    assert [p.collection_path for p in parents] == ["/api/folder/"]


# --- side-effect safeguards --------------------------------------------------------------------------------------

_CONFIG_SPEC = {
    "/retrieval/config/update": {"post": {"operationId": "update_rag_config", "responses": _OK}},
    "/retrieval/embedding/update": {"post": {"summary": "Update Embedding Config", "responses": _OK}},
    "/users/default/permissions": {"post": {"responses": _OK}},
    "/system": {"put": {"responses": _OK}},
    "/admin/maintenance/clean": {"post": {"responses": _OK}},
    "/settings/items": {"post": {"responses": _OK}, "get": {"responses": _OK}},
    "/settings/items/{id}": {"get": {"responses": _OK}},
    "/notes/search": {"post": {"responses": _OK}},
}


def test_global_config_operations() -> None:
    keys = global_config_operations(_spec(_CONFIG_SPEC).operations)
    assert keys == {
        "POST /retrieval/config/update",
        "POST /retrieval/embedding/update",
        "POST /users/default/permissions",
        "PUT /system",
    }


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_global_config_is_never_sent(on: bool) -> None:
    spec = _spec(_CONFIG_SPEC)
    keys = global_config_operations(spec.operations) if on else frozenset()
    client, *_ = _stack(spec, lambda r: httpx.Response(200, json={"ok": True}))
    client._is_protected = lambda m, p: pipeline._is_global_config(spec, keys, m, p)
    probe = Probe("p", "alice", "POST", "/retrieval/config/update", body={"x": 1})
    if on:
        with pytest.raises(ProtectedOperationError):
            client.send(probe)
        assert not client.ledger
    else:
        assert client.send(probe).status_code == 200
    assert client.send(Probe("q", "alice", "POST", "/notes/search", body={})).status_code == 200


class _MembersLab:
    """Groups with members. ``POST /groups/{g}/members/{u}`` does not exist (404): a membership cannot be re-made
    through the association route, so removing one cannot be undone by the experiment."""

    def __init__(self) -> None:
        self.groups: dict[str, set[str]] = {"g1": {"u1", "u2"}}
        self.next_id = 1

    def handler(self, request: httpx.Request) -> httpx.Response:
        parts = [p for p in request.url.path.split("/") if p]
        if parts == ["groups"] and request.method == "POST":
            gid = f"n{self.next_id}"
            self.next_id += 1
            self.groups[gid] = set()
            return httpx.Response(201, json={"id": gid})
        if len(parts) == 2 and parts[0] == "groups":
            if request.method == "DELETE":
                self.groups.pop(parts[1], None)
                return httpx.Response(204)
            return httpx.Response(200, json={"id": parts[1]}) if parts[1] in self.groups else httpx.Response(404)
        if len(parts) == 4 and parts[2] == "members":
            members = self.groups.get(parts[1])
            if members is None or request.method == "POST":
                return httpx.Response(404, json={"msg": "Cannot POST"})
            if request.method == "DELETE" and parts[3] in members:
                members.discard(parts[3])
                return httpx.Response(200, json={"msg": "deleted"})
        return httpx.Response(404)


_MEMBERS_SPEC = {
    "/groups": {"post": {"requestBody": _body({"title": {"type": "string"}}), "responses": _OK}},
    "/groups/{g}": {
        "parameters": [{"name": "g", "in": "path", "required": True, "schema": {"type": "string"}}],
        "get": {"responses": _OK}, "delete": {"responses": _OK},
    },
    "/groups/{g}/members/{u}": {
        "parameters": [{"name": "g", "in": "path", "required": True, "schema": {"type": "string"}},
                       {"name": "u", "in": "path", "required": True, "schema": {"type": "string"}}],
        "delete": {"responses": _OK},
    },
}


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_destructive_association_control_never_touches_a_shared_parent(on: bool) -> None:
    lab = _MembersLab()
    spec = _spec(_MEMBERS_SPEC)
    client, _budget, _pool, _fixtures, executor, _resolver = _stack(spec, lab.handler)
    executor.dedicated_fixtures = on
    shared = Resource("g1", "alice", "/groups/{g}", "/groups/g1", "/groups")
    op = spec.match_path("DELETE", "/groups/g1/members/u2")
    m = executor.execute_association(parent_resource=shared, actor_name="bob", assoc_op=op,
                                     assoc_path="/groups/g1/members/u2")
    shared_deletes = [o for o in client.ledger if o.probe.method == "DELETE" and o.probe.path.startswith("/groups/g1/")]
    if on:
        assert lab.groups["g1"] == {"u1", "u2"} and not shared_deletes
        assert m.outcome == CellOutcome.UNAVAILABLE
    else:
        assert "u2" not in lab.groups["g1"] and shared_deletes


# --- graceful deadline -------------------------------------------------------------------------------------------

def test_soft_deadline_shares_the_clock_and_keeps_the_hard_limit() -> None:
    hard = Deadline(timeout_seconds=100.0)
    soft = SoftDeadline.of(hard, 0.5)
    assert soft.timeout_seconds == 100.0 and soft.started_monotonic == hard.started_monotonic
    soft.check()
    soft.started_monotonic -= 60.0
    with pytest.raises(SoftDeadlineReached):
        soft.check()
    assert isinstance(SoftDeadlineReached("x"), DeadlineExpiredError)


def _bola_scan(tmp_path: Path, on: bool, monkeypatch: pytest.MonkeyPatch, *, soft: bool) -> Any:
    lab = BolaLab()
    grid = GridConfig(**_BASE_GRID, **FLAGS_ON, graceful_deadline=on)
    cfg = _config(tmp_path, 1500, grid)

    def stop(**_kw: Any) -> None:
        # Off, only the hard deadline exists: the same moment is the hard error the grid stage raised before.
        raise SoftDeadlineReached("soft") if soft and on else DeadlineExpiredError("hard")

    def hard_cleanup(*_a: Any, **_k: Any) -> None:
        raise DeadlineExpiredError("hard deadline during cleanup")

    monkeypatch.setattr(pipeline, "stage_read_grid", stop)
    if not soft:
        monkeypatch.setattr(pipeline, "cleanup_synthesized", hard_cleanup)
    return pipeline.run_scan(cfg, transport=httpx.MockTransport(lab.handler))


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_soft_deadline_stops_the_grid_and_writes_artefacts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           on: bool) -> None:
    summary = _bola_scan(tmp_path, on, monkeypatch, soft=True)
    md = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    md = md.get("metadata", md)
    assert summary.output_paths["results"].is_file() and summary.output_paths["requests.jsonl"].is_file()
    if on:
        assert summary.stopped_early == "SOFT_DEADLINE" and md["stopped"] == "soft_deadline"
        assert md["deadline_control"]["stopped_at"]["requests"] > 0
        assert md["deadline_control"]["partial"] is False
    else:
        assert summary.stopped_early == "DEADLINE_EXPIRED" and "deadline_control" not in md


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_hard_deadline_keeps_collected_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on: bool) -> None:
    if not on:
        with pytest.raises(DeadlineExpiredError):
            _bola_scan(tmp_path, on, monkeypatch, soft=False)
        assert not (tmp_path / "run-output" / "results.json").exists()
        return
    summary = _bola_scan(tmp_path, on, monkeypatch, soft=False)
    md = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    md = md.get("metadata", md)
    assert summary.output_paths["results"].is_file()
    assert md["stopped"] == "hard_deadline"
    assert md["deadline_control"]["partial"] is True and "cleanup" in md["deadline_control"]["interrupted_stages"]
    assert json.loads(summary.output_paths["results"].read_text(encoding="utf-8"))
