"""Side-effect safeguards for the coverage channels merged from ``fix/cov-3lab``: copy routes are never bound or
sent to a shared seed (``safe_skip_clone_routes``), and a shared-parent grant is revoked once measured
(``safe_revoke_grants``). Each flag off and on."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import unquote

import httpx
import pytest

from falsifyrest.config import GridConfig, load_config
from falsifyrest.engine.grant_revoke import grant_cleanup_tags, grant_values, revoke_requests
from falsifyrest.priors.safety import is_clone_operation
from falsifyrest.stages.mutation_grid import stage_mutation_grid
from falsifyrest.substrate.budget import Deadline
from falsifyrest.substrate.models import Probe, Resource
from tests.test_casegen import _OK, _body, _spec, _stack

SAFE_FLAGS = ("safe_skip_clone_routes", "safe_revoke_grants")
_MEMBER_BODY = _body({"email": {"type": "string", "format": "email"}, "role": {"type": "string"}})


def _spec_with(revoke: bool) -> Any:
    paths: dict[str, Any] = {
        "/bases": {"get": {"responses": _OK},
                   "post": {"requestBody": _body({"title": {"type": "string"}}), "responses": _OK}},
        "/bases/{baseId}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
        "/bases/{baseId}/users": {"post": {"requestBody": _MEMBER_BODY, "responses": _OK}},
        "/meta/duplicate/{baseId}": {"post": {"operationId": "duplicateBase", "responses": _OK}},
        "/jobs/{baseId}": {"post": {"responses": _OK}},
    }
    if revoke:
        paths["/bases/{baseId}/users/{userRef}"] = {"delete": {"responses": _OK}}
    return _spec(paths)


class _Lab:
    """Bases with members. A member may invite (by e-mail) and remove an invitation; anyone else is refused.
    ``/meta/duplicate/{id}`` copies a base, ``/jobs/{id}`` is a harmless orphan route."""

    def __init__(self) -> None:
        self.bases: dict[str, dict[str, Any]] = {
            "shared": {"owner": "alice", "members": {"alice", "bob"}, "invited": []},
            "b0": {"owner": "alice", "members": {"alice"}, "invited": []},
        }
        self.seq = 0
        self.copies = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        actor, method = req.headers.get("x-actor", ""), req.method
        parts = [unquote(p) for p in req.url.path.split("/") if p]
        if parts == ["bases"] and method == "POST":
            self.seq += 1
            bid = f"fx{self.seq}"
            self.bases[bid] = {"owner": actor, "members": {actor}, "invited": []}
            return httpx.Response(201, json={"id": bid, "title": "t"})
        if parts == ["bases"]:
            return httpx.Response(200, json=[{"id": b} for b, v in self.bases.items() if actor in v["members"]])
        key = parts[2] if parts[:2] == ["meta", "duplicate"] else parts[1] if len(parts) > 1 else ""
        base = self.bases.get(key)
        if base is None or actor not in base["members"]:
            return httpx.Response(403, json={"msg": "forbidden"})
        if parts[:2] == ["meta", "duplicate"]:
            self.copies += 1
            return httpx.Response(200, json={"id": f"copy{self.copies}"})
        if parts[0] == "jobs":
            return httpx.Response(200, json={"queued": True})
        if len(parts) == 2 and method == "GET":
            return httpx.Response(200, json={"id": key, "invited": list(base["invited"])})
        if len(parts) == 2 and method == "DELETE":
            del self.bases[key]
            return httpx.Response(200, json={})
        if parts[2:3] == ["users"] and len(parts) == 4 and method == "DELETE":
            if parts[3] not in base["invited"]:
                return httpx.Response(404, json={"msg": "no such invitation"})
            base["invited"].remove(parts[3])
            return httpx.Response(200, json={})
        if parts[2:] == ["users"]:
            email = json.loads(req.content or b"{}").get("email")
            if email in base["invited"]:
                return httpx.Response(400, json={"msg": "already invited"})
            base["invited"].append(email)
            return httpx.Response(200, json={"msg": "invited"})
        return httpx.Response(404, json={})


def _run(flags: dict[str, Any], *, revoke_route: bool = True) -> tuple[list[Any], list[Any], _Lab]:
    lab = _Lab()
    spec = _spec_with(revoke_route)
    client, budget, pool, _f, executor, resolver = _stack(spec, lab.handler, limit=3000)
    executor.revoke_grants = bool(flags.get("safe_revoke_grants"))  # what ``run_scan`` hands the executor
    b0 = Resource("b0", "alice", "/bases/{baseId}", "/bases/b0", "/bases", body={"id": "b0"})
    shared = Resource("shared", "alice", "/bases/{baseId}", "/bases/shared", "/bases", body={"id": "shared"})
    pool.add(b0)
    pool.add(shared)
    client.send(Probe("pre", "bob", "GET", "/bases/shared"))
    cfg = SimpleNamespace(
        grid=SimpleNamespace(enable_write_delete=True, enable_lifecycle_revoke=False, max_write_fields=1,
                             coverage_first=True, hypothesis_scheduling=False, deep_grounding=True,
                             reference_creates=False, seed_value_binding=True, shared_parent_actions=True, **flags),
        safety=SimpleNamespace(protected_operations=()),
    )
    cases: list[Any] = []
    stage_mutation_grid(
        config=cfg, balanced_resources=[b0], client=client, openapi=spec, budget=budget,  # type: ignore[arg-type]
        deadline=Deadline(timeout_seconds=60.0), pool=pool, identity=executor.identity, priors=executor.priors,
        executor=executor, resolver=resolver, declared_channels=[], lifecycle_pairs={}, cases=cases,
    )
    return cases, [o.probe for o in client.ledger], lab


def _write_run_yaml(tmp_path: Path) -> Path:
    (tmp_path / "openapi.json").write_text("{}", encoding="utf-8")
    run = tmp_path / "run.yaml"
    run.write_text("target:\n  base_url: http://lab\n  openapi: openapi.json\nactors:\n  - name: alice\n  - name: bob\n",
                   encoding="utf-8")
    return run


def test_safeguard_flags_are_off_in_code_on_in_load_config_and_switch_alone(tmp_path: Path) -> None:
    assert all(getattr(GridConfig(), f) is False for f in SAFE_FLAGS)
    base = load_config(_write_run_yaml(tmp_path))
    assert all(base.effective_settings()["grid"][f] is True for f in SAFE_FLAGS)
    for flag in SAFE_FLAGS:
        cfg = dataclasses.replace(base, grid=dataclasses.replace(base.grid, **{flag: False}))
        grid = cfg.effective_settings()["grid"]
        assert grid[flag] is False
        assert {k: v for k, v in grid.items() if k != flag} == {
            k: v for k, v in dataclasses.asdict(base.grid).items() if k != flag
        }


def test_copy_routes_are_recognised_by_static_path_word_or_operation_id() -> None:
    spec = _spec({
        "/meta/duplicate/{baseId}": {"post": {"responses": _OK}},
        "/items/{id}/clone": {"post": {"responses": _OK}},
        "/items/{id}/export": {"post": {"operationId": "copyItemToFolder", "responses": _OK}},
        "/items/{copyId}/run": {"post": {"responses": _OK}},
        "/copies": {"get": {"responses": _OK}},
        "/jobs/{baseId}": {"post": {"summary": "copy the base", "responses": _OK}},
    })
    assert is_clone_operation(spec.get("POST", "/meta/duplicate/{baseId}"))
    assert is_clone_operation(spec.get("POST", "/items/{id}/clone"))
    assert is_clone_operation(spec.get("POST", "/items/{id}/export"))
    assert not is_clone_operation(spec.get("POST", "/items/{copyId}/run"))  # a parameter name is no action word
    assert not is_clone_operation(spec.get("GET", "/copies"))  # a read never copies
    assert not is_clone_operation(spec.get("POST", "/jobs/{baseId}"))  # the summary does not count


@pytest.mark.parametrize("flag", [False, True], ids=["off", "on"])
def test_orphan_copy_route_is_never_bound_with_the_flag(flag: bool) -> None:
    cases, probes, lab = _run({"safe_skip_clone_routes": flag})
    dup = [p for p in probes if p.path.startswith("/meta/duplicate/")]
    assert bool(dup) is not flag and (lab.copies > 0) is not flag
    assert any(c.operation == "POST /meta/duplicate/{baseId}" for c in cases) is not flag
    # the harmless orphan route stays measured either way
    assert any(c.operation == "POST /jobs/{baseId}" for c in cases)


@pytest.mark.parametrize("flag", [False, True], ids=["off", "on"])
def test_shared_parent_grant_is_revoked_after_the_case_with_the_flag(flag: bool) -> None:
    cases, probes, lab = _run({"safe_revoke_grants": flag})
    (case,) = [c for c in cases if c.case_id.endswith(":shared_parent")]
    invites = [p for p in probes if p.actor == "bob" and p.path == "/bases/shared/users" and p.method == "POST"]
    assert len(invites) == 2
    revokes = [p for p in probes if p.method == "DELETE" and p.path.startswith("/bases/shared/users/")]
    tags = set(case.measurements["evidence"])
    if flag:
        assert lab.bases["shared"]["invited"] == []
        assert {p.actor for p in revokes} == {"bob"} and all(p.tag == "cleanup" for p in revokes)
        # the revocations come after every trial of the case
        last_trial = max(i for i, p in enumerate(probes) if p in invites)
        assert all(probes.index(p) > last_trial for p in revokes)
        assert "grant_revoked" in tags
    else:
        assert len(lab.bases["shared"]["invited"]) == 2 and not revokes
        assert not tags & {"grant_revoked", "grant_revoke_failed", "grant_revoke_no_route"}


def test_a_grant_without_a_revoke_route_is_recorded_as_such() -> None:
    cases, probes, lab = _run({"safe_revoke_grants": True}, revoke_route=False)
    (case,) = [c for c in cases if c.case_id.endswith(":shared_parent")]
    assert "grant_revoke_no_route" in case.measurements["evidence"]
    assert len(lab.bases["shared"]["invited"]) == 2
    assert not any(p.tag == "cleanup" and "/users" in p.path for p in probes)


def test_revoke_candidates_and_cleanup_tags() -> None:
    spec = _spec_with(True)
    target = Resource("shared", "alice", "/bases/{baseId}", "/bases/shared", "/bases", body={"id": "shared"})
    assert grant_values({"id": 7, "userId": "u9", "name": "x"}, {"email": "a@x.test", "role": "r"}) == [
        "7", "u9", "a@x.test"
    ]
    reqs = revoke_requests(spec, "/bases/shared/users", target, {"msg": "ok"}, {"email": "a@x.test"})
    assert reqs == [("DELETE", "/bases/shared/users/a@x.test", None)]
    assert revoke_requests(_spec_with(False), "/bases/shared/users", target, {}, {"email": "a@x.test"}) == []
    assert grant_cleanup_tags({"status": "revoked"}) == ("grant_revoked",)
    assert grant_cleanup_tags({"status": "failed"}) == ("grant_revoke_failed",)
    assert grant_cleanup_tags({"status": "none"}) == () and grant_cleanup_tags(None) == ()


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_run_scan_records_the_grant_cleanup_counts_with_the_flag(tmp_path: Path, on: bool) -> None:
    from falsifyrest import pipeline
    from tests.fixtures.bola_lab import BolaLab
    from tests.test_neutrality_bola import _BASE_GRID, FLAGS_ON, _config

    grid = GridConfig(**_BASE_GRID, **FLAGS_ON, **{f: on for f in SAFE_FLAGS})
    summary = pipeline.run_scan(_config(tmp_path, 1500, grid), transport=httpx.MockTransport(BolaLab().handler))
    manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    md = manifest.get("metadata", manifest)
    assert {f: md["effective_settings"]["grid"][f] for f in SAFE_FLAGS} == {f: on for f in SAFE_FLAGS}
    if on:
        assert md["grant_cleanup"] == {"grant_revoked": 0, "grant_revoke_failed": 0, "grant_revoke_no_route": 0}
    else:
        assert "grant_cleanup" not in md
