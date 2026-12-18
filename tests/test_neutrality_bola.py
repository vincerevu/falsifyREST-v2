"""Coverage features never change which violations are found (BOLA-Lab).

Mini-SynthLab has no object-level bug that survives ownership mis-assignment, which hid the dev9 regression where a
coverage feature changed who the tool believed owned an object. BOLA-Lab has real BOLA reads and writes, listings
scoped to the caller and paginated, a same-tenant shared type, controls, and a child type with a foreign key and a
parent slug. With every coverage flag on: no baseline VIOLATED finding is lost, no control is reported, every seed's
owner is its creator or an actor listing it on the first page of its own listing, and no foreign-key field carries a
slug."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from falsifyrest.config import (
    BudgetConfig,
    GlobalOraclesConfig,
    GridConfig,
    PriorsConfig,
    RunConfig,
    SafetyConfig,
    TargetConfig,
)
from falsifyrest.pipeline import ScanSummary, run_scan
from falsifyrest.substrate.models import Actor, AuthConfig, Verdict
from tests.fixtures.bola_lab import (
    BOLA_LAB_SPEC,
    BOLA_OPERATIONS,
    CONTROL_PREFIXES,
    FK_FIELDS,
    BolaLab,
)

BUDGETS = (400, 600, 1000, 2000)
_BASE_GRID = {"max_cells_per_case": 8}
FLAGS_ON = {
    "coverage_first": True,
    "deep_grounding": True,
    "ownership_budget_share": 0.06,
    "hypothesis_scheduling": True,
    "anchor_seeking": True,
    "state_synthesis": True,
    "sharing_synthesis": True,
    "channel_discovery": True,
}
_COLLECTIONS = {f"/api/{t}" for t in BolaLab.TYPES}
_OWNER_SCOPED = ("notes", "tickets", "accounts", "projects", "tasks")


def _config(out: Path, max_requests: int, grid: GridConfig) -> RunConfig:
    spec_path = out / "openapi.json"
    spec_path.write_text(json.dumps(BOLA_LAB_SPEC), encoding="utf-8")
    roles = {"owner_a": ("member", "A"), "peer_a": ("member", "A"), "admin_a": ("admin", "A"), "owner_b": ("member", "B")}
    actors = tuple(
        Actor(n, role=r, tenant=t, auth=AuthConfig(type="bearer", static_value=BolaLab.TOKENS[n]))
        for n, (r, t) in roles.items()
    )
    return RunConfig(
        target=TargetConfig(base_url="http://bola.local", openapi=spec_path, disposable=True),
        output_dir=out / "run-output",
        actors=actors,
        budget=BudgetConfig(max_requests=max_requests, timeout_seconds=120.0),
        grid=grid,
        global_oracles=GlobalOraclesConfig(role_lattice=True, subject_exposure=True),
        priors=PriorsConfig(enable_name_priors=True),
        safety=SafetyConfig(),
    )


def _scan(tmp_path: Path, name: str, max_requests: int, flags: dict[str, Any]) -> tuple[ScanSummary, BolaLab]:
    lab = BolaLab()
    out = tmp_path / name
    out.mkdir(parents=True)
    cfg = _config(out, max_requests, GridConfig(**_BASE_GRID, **flags))
    cfg = dataclasses.replace(cfg, budget=BudgetConfig(max_requests=max_requests, timeout_seconds=120.0))
    return run_scan(cfg, transport=httpx.MockTransport(lab.handler)), lab


def _violated(summary: ScanSummary) -> set[tuple[str, str]]:
    return {(f.operation, str(f.violation_basis)) for f in summary.findings if f.verdict == Verdict.VIOLATED}


def _is_control(operation: str) -> bool:
    path = operation.split(" ", 1)[1]
    return path.startswith(CONTROL_PREFIXES)


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[tuple[int, bool], tuple[ScanSummary, BolaLab]]:
    root = tmp_path_factory.mktemp("bola")
    return {
        (budget, on): _scan(root, f"b{budget}_{'on' if on else 'off'}", budget, FLAGS_ON if on else {})
        for budget in BUDGETS
        for on in (False, True)
    }


@pytest.mark.parametrize("budget", BUDGETS)
def test_flags_off_reports_the_bola_endpoints_and_not_the_controls(runs: Any, budget: int) -> None:
    summary, _ = runs[(budget, False)]
    ops = {op for op, _ in _violated(summary)}
    # At 400 requests the unchanged baseline has not reached the ticket read yet (it measures notes first); from 600 on
    # every BOLA endpoint is within reach. The flags-on test below is relative to whatever the baseline found.
    required = BOLA_OPERATIONS if budget >= 600 else tuple(o for o in BOLA_OPERATIONS if "/notes/" in o)
    for bola in required:
        assert bola in ops, f"{bola} not VIOLATED at {budget} requests; got {sorted(ops)}"
    assert not [op for op in ops if _is_control(op)]


@pytest.mark.parametrize("budget", BUDGETS)
def test_flags_on_keep_every_baseline_violation_and_report_no_control(runs: Any, budget: int) -> None:
    off, _ = runs[(budget, False)]
    on, _ = runs[(budget, True)]
    lost = _violated(off) - _violated(on)
    assert not lost, f"flags on lost VIOLATED findings at {budget} requests: {sorted(lost)}"
    assert not [op for op, _ in _violated(on) if _is_control(op)]


def _request_rows(summary: ScanSummary) -> list[dict[str, Any]]:
    text = summary.output_paths["requests.jsonl"].read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def _legitimate_owners(rows: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Who may be recorded as the owner of an id: its creator, or an actor that listed it on page 1 of its own listing."""
    owners: dict[str, set[str]] = {}
    for r in rows:
        body = _json(r.get("resp") or "")
        if r["method"] == "POST" and r["status"] == 201 and isinstance(body, dict) and "id" in body:
            owners.setdefault(str(body["id"]), set()).add(r["actor"])
        elif (r["method"] == "GET" and r["path"] in _COLLECTIONS and r["status"] == 200 and isinstance(body, dict)
              and str((r.get("query") or {}).get("page", "1")) == "1"):
            for item in body.get("items", []):
                for key in ("id", "slug"):
                    if item.get(key):
                        owners.setdefault(str(item[key]), set()).add(r["actor"])
    return owners


@pytest.mark.parametrize("budget", BUDGETS)
def test_flags_on_record_only_legitimate_seed_owners(runs: Any, budget: int) -> None:
    summary, lab = runs[(budget, True)]
    legit = _legitimate_owners(_request_rows(summary))
    seeds = json.loads(summary.output_paths["seeds.json"].read_text(encoding="utf-8"))
    assert seeds
    checked = 0
    for row in seeds:
        rid = str(row["resource_id"])
        if rid not in legit:  # never listed or created through a recorded request (e.g. an unlisted child)
            continue
        checked += 1
        assert row["owner"] in legit[rid], f"{rid} ({row['item_path']}) owned by {row['owner']}, legitimate {legit[rid]}"
        truth = lab.true_owner(rid)
        if truth is not None and row["item_path"].split("/")[2] in _OWNER_SCOPED:
            assert row["owner"] == truth, f"{rid} ({row['item_path']}) recorded owner {row['owner']}, true owner {truth}"
    assert checked >= 10, f"only {checked} of {len(seeds)} seeds could be checked"


@pytest.mark.parametrize("budget", BUDGETS)
def test_flags_on_never_put_a_slug_in_a_foreign_key_field(runs: Any, budget: int) -> None:
    _, lab = runs[(budget, True)]
    slugs = {p["slug"] for p in lab.store["projects"].values()}
    seen = 0
    for entry in lab.log:
        body = _json(entry["body"])
        pairs = list(entry["query"].items()) + (list(body.items()) if isinstance(body, dict) else [])
        for key, value in pairs:
            if key in FK_FIELDS or key.lower().endswith("id"):
                seen += 1
                assert str(value) not in slugs, f"{entry['method']} {entry['path']}: {key}={value!r} is a slug"
    assert seen, "no foreign-key value was ever sent"
