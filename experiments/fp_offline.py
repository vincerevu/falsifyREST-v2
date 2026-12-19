"""Offline re-adjudication of logged runs under the false-positive guards M1, M3, M4, M5, M6 (no HTTP, no docker).

Every case in ``results.json`` is replayed through the real adjudicator of this worktree from its recorded evidence
(the replay of ``exp/oracle-ablation`` 1a0582a, ``experiments/oracle_ablation.py``). Each variant then changes only
the evidence its guard changes, using the tool's own functions of this worktree:

  M1  NOAUTH ``uniform_non_subject`` recomputed with ``SeedPool.shared_ids_in`` (pool rebuilt from the grounding
      listings of ``requests.jsonl``, bodies from the same log; a body cut at 2000 characters is repaired to its
      complete records). A case
      whose original-rule recomputation does not give the logged value keeps the logged value.
  M3  NOAUTH re-decided with ``require_observed_refusal`` and ``observed_anonymous_refusal`` over the whole log.
  M4  NOAUTH ``spec_security_default`` from ``OpenAPISpec.default_security_keys`` on the run's spec.
  M5  an object-exposure case is dropped when the owner's logged copy of the refused object ``marks_public``.
  M6  ``downgrade_cross_route_reads`` (reference only).
  Q-final  the quality-round default set that can be replayed from the logs: M1 + M3 + M5, plus
      P1   ``anchor_on_treated_object``: a VIOLATED write/delete/action grid case whose treatment ran on fresh fixtures
           gets the fixtures (the owner's "before" read just ahead of each logged treatment of the same operation
           and tester) and the case object (seed, owner's last 2xx read) with ``access_signature``; read-route
           anchors are about the case object.
      NF   the 404 rule: an object-exposure refusal answered 404/410 counts only when ``not_found_existence_proven``.
      SID  stage object identity: a swap case on a per-parent key (``per_parent_keys``) or whose logged bodies share
           no value (``obs_shares_values``) is dropped; an FK case resolved by the id-only fallback (no collection
           with the field's stem) whose anchor collection does not fit the field (``stems_related``) is dropped.
      M2 and the side-effect safeguards change requests and need a live run.
  B-F206 / B-F900  EvoMaster-style rules over ``requests.jsonl`` (see ``f206_cases`` / ``f900_cases``).

Output mirrors the run layout: ``<out>/<variant>/<run-tag>/<lab>/rep1/artifacts/results.json``, with a credential-free
``rep1/config.yaml`` (actor name/role/anonymous, spec path) for ``score_strict.py``. Never writes into a run folder.

  python experiments/fp_offline.py --out C:/falsifyREST-runs/offline-fp [--runs dev9,r5,r6] [--metrics m.json]
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
WT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WT / "src"))

import yaml  # noqa: E402

import falsifyrest  # noqa: E402
from falsifyrest.global_oracles.object_exposure import (  # noqa: E402  # noqa: E402
    MIN_REFUSALS,
    ObjectExposureEvent,
    marks_public,
    not_found_existence_proven,
)
from falsifyrest.global_oracles.role_lattice import RoleAnomaly  # noqa: E402
from falsifyrest.global_oracles.subject_exposure import SubjectExposureEvent  # noqa: E402
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, StateChange  # noqa: E402
from falsifyrest.grid.hypotheses import IntentHypothesis  # noqa: E402
from falsifyrest.grid.primitives_support import CellMeasurement  # noqa: E402
from falsifyrest.grid.resolver_support import GridEvidence  # noqa: E402
from falsifyrest.grounding.routes import extract_items, extract_resource_id  # noqa: E402
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem  # noqa: E402
from falsifyrest.stages import zero_param as zp  # noqa: E402
from falsifyrest.stages.cross_parent import obs_shares_values, per_parent_keys  # noqa: E402
from falsifyrest.stages.fk_injection import stems_related  # noqa: E402
from falsifyrest.substrate.models import (  # noqa: E402
    Actor,
    Anchor,
    Observation,
    Probe,
    Resource,
    ScopeEvidenceSource,
    access_signature,
    is_soft_error_obs,
)
from falsifyrest.substrate.openapi import load_openapi  # noqa: E402
from falsifyrest.verdict import adjudicator as adj  # noqa: E402
from falsifyrest.verdict.scorer import score_case  # noqa: E402

assert Path(falsifyrest.__file__).resolve().is_relative_to(WT), falsifyrest.__file__

RUNS_ROOT = Path(r"C:\falsifyREST-runs")
RUNS = {
    "dev9": ("dev9-flags-97bd07c", RUNS_ROOT / "pipefix" / "dev9-flags-97bd07c",
             ["memos", "lunary", "kimai", "snipeit", "immich", "openwebui", "nocodb", "mealie", "vikunja"]),
    "r5": ("v4-heldout-r5", RUNS_ROOT / "v4-heldout-r5", ["harbor", "homebox", "tandoor", "wger", "openproject"]),
    "r6": ("v4-heldout-r6", RUNS_ROOT / "v4-heldout-r6", ["harbor", "homebox", "tandoor", "wger", "openproject"]),
}
REQUIRED = ("results.json", "manifest.json", "requests.jsonl", "seeds.json", "findings.json", "report.md")
VARIANTS: dict[str, frozenset[str]] = {
    "V-base": frozenset(),
    "M1": frozenset({"M1"}),
    "M3": frozenset({"M3"}),
    "M4": frozenset({"M4"}),
    "M5": frozenset({"M5"}),
    "M1+M5": frozenset({"M1", "M5"}),
    "M1+M3+M5": frozenset({"M1", "M3", "M5"}),
    "M1+M4+M5": frozenset({"M1", "M4", "M5"}),
    "M6-ref": frozenset({"M6"}),
    "Q-final": frozenset({"M1", "M3", "M5", "P1", "NF", "SID"}),
}
BASELINES = ("B-F206", "B-F900", "B-F206+F900")
WRITE_VERBS = ("DELETE", "PUT", "PATCH")
RESP_CAP = 2000  # pipeline._write_request_log keeps the first 2000 characters of a body
WRITE_ONLY: set[str] | None = None


# ---------------------------------------------------------------- inputs (credential-free)


def lab_inputs(run: str, lab: str) -> dict[str, Any] | None:
    tag, root, _ = RUNS[run]
    art = root / lab / "rep1" / "artifacts"
    if not all((art / f).is_file() for f in REQUIRED):
        return None
    if run == "dev9":
        cfg = art / "config.yaml" if (art / "config.yaml").exists() else art.parent / "config.yaml"
    else:
        cfg = RUNS_ROOT / "v4lab" / "configs" / tag / f"{lab}.yaml"
    raw = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    actors: dict[str, Actor] = {}
    public_actors = []
    for a in raw.get("actors") or []:  # name, role, tenant, anonymous only: auth fields are never read out
        name, role = str(a.get("name")), str(a.get("role", "user"))
        anon = bool(a.get("anonymous", False)) or role.upper() == "ANONYMOUS" or (
            not isinstance(a.get("auth"), dict) and name.lower() == "anonymous")
        actors[name] = Actor(name=name, role=role, tenant=a.get("tenant"), anonymous=anon)
        public_actors.append({"name": name, "role": role, "tenant": a.get("tenant"), "anonymous": anon})
    spec_trusted = bool((raw.get("target") or {}).get("spec_authoritative", True))
    man = json.loads((art / "manifest.json").read_text(encoding="utf-8"))
    md = man.get("metadata", man)
    return {
        "art": art, "tag": tag, "actors": actors, "public_actors": public_actors, "spec_trusted": spec_trusted,
        "spec_path": md.get("openapi_path"), "manifest": man,
        "allow_owner_field": bool(md.get("allow_non_refusal_owner_field")),
        "commit": str((md.get("code_version") or {}).get("git_commit", "?"))[:7],
        "results": json.loads((art / "results.json").read_text(encoding="utf-8")),
    }


def read_requests(art: Path) -> list[dict[str, Any]]:
    with (art / "requests.jsonl").open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


# ---------------------------------------------------------------- replay (from exp/oracle-ablation 1a0582a)


def _anchor(d: dict) -> Anchor:
    src = d.get("source")
    return Anchor(kind=d.get("kind", ""), source=ScopeEvidenceSource(src) if src else None,
                  operation=d.get("operation", ""), actor=d.get("actor", ""),
                  statuses=tuple(d.get("statuses") or ()), detail=d.get("detail", ""))


def _cell(s: str) -> CellMeasurement:
    parts = s.split(":")
    slot, channel, state, action, outcome = parts[0], parts[1], parts[2], parts[3], parts[-1]
    actor = ":".join(parts[4:-1])
    return CellMeasurement(Cell(ActorSlot(slot), channel, StateChange(state), Action(action)), actor, CellOutcome(outcome))


def grid_evidence(case: dict, actors: dict[str, Actor], allow_owner_field: bool) -> GridEvidence:
    m = case["measurements"]
    reason = case.get("reason") or ""
    tester = case["tester"]
    actor = actors.get(tester)
    return GridEvidence(
        case_id=case["case_id"], operation=case["operation"],
        resource=Resource(resource_id=case.get("resource_id") or "", owner=case.get("owner") or "",
                          operation_path=case["operation"].split(" ", 1)[-1], item_path=""),
        tester=tester, action=Action(m["action"]), primary_outcome=CellOutcome(m["primary_outcome"]),
        primary_statuses=tuple(m.get("primary_statuses") or ()), spec_requires_auth=m.get("spec_requires_auth"),
        same_tenant=bool(m.get("same_tenant")), tester_anonymous=bool(actor and actor.anonymous),
        owner_field_mismatch=bool(m.get("owner_field_mismatch")), allow_non_refusal_owner_field=allow_owner_field,
        alive_hypotheses={IntentHypothesis(h) for h in m.get("alive_hypotheses") or ()},
        refuted_hypotheses={IntentHypothesis(h) for h in m.get("refuted_hypotheses") or ()},
        supported_hypotheses={IntentHypothesis(h): w for h, w in (m.get("supported_hypotheses") or {}).items()},
        relevant_actors=frozenset(m["relevant_actors"]) if "relevant_actors" in m else None,
        measurements=[_cell(c) for c in m.get("cells") or ()],
        anchors=[_anchor(a) for a in case.get("anchors") or ()],
        evidence_tags=list(m.get("evidence") or ()), query=dict(m.get("query") or {}),
        detail=reason.split(":", 1)[1] if reason.startswith("PRIMARY_UNAVAILABLE:") else "",
    )


STAGE_KINDS = {"fk": "FK_INJECTION", "qfk": "QUERY_FK_READ", "swap": "CROSS_PARENT_SWAP", "noauth": "NOAUTH"}


def stage_evidence(case: dict, kind: str) -> adj.StageProbeEvidence:
    m = case["measurements"]
    anchors = [_anchor(a) for a in case.get("anchors") or ()]
    first = anchors[0] if anchors and kind != "NOAUTH" else None
    return adj.StageProbeEvidence(
        kind=kind, case_id=case["case_id"], operation=case["operation"], tester=case["tester"], reproduced=True,
        owner=case.get("owner"), resource_id=case.get("resource_id"), anchor=first,
        spec_requires_auth=m.get("spec_requires_auth"), uniform_non_subject=bool(m.get("uniform_non_subject")),
        statuses=tuple(m.get("primary_statuses") or ()), measurements=dict(m))


def replay(case: dict, actors: dict[str, Actor], allow_owner_field: bool, ev_override: Any = None):
    kind = case["case_id"].split(":", 1)[0]
    m = case["measurements"]
    anchors = [_anchor(a) for a in case.get("anchors") or ()]
    if kind == "grid":
        return adj.adjudicate_grid_evidence(grid_evidence(case, actors, allow_owner_field))
    if kind in STAGE_KINDS:
        ev = ev_override if ev_override is not None else stage_evidence(case, STAGE_KINDS[kind])
        return adj.adjudicate_stage_probe(ev)
    if kind == "role":
        return adj.adjudicate_role_anomaly(RoleAnomaly(
            kind=m["kind"], operation=case["operation"], allowed_group=m["allowed_group"],
            refused_group=m["refused_group"], tenant=m["tenant"], witness_operations=tuple(m["witness_operations"]),
            anchor=anchors[0], repeated_refusals=m["repeated_refusals"], tester_actor=case["tester"]))
    if kind == "object":
        return adj.adjudicate_object_exposure(ObjectExposureEvent(
            operation=case["operation"], tester=case["tester"],
            resource=Resource(resource_id=case.get("resource_id") or "", owner=case.get("owner") or "",
                              operation_path="", item_path=m["refused_item"]),
            refused_operation=m["refused_operation"], refusal_statuses=anchors[0].statuses,
            exposure_count=m["exposure_count"], shared_values=m["shared_values"], anchor=anchors[0]))
    if kind == "subject":
        return adj.adjudicate_subject_exposure(SubjectExposureEvent(
            operation=case["operation"], tester=case["tester"], subject_actor=m["subject_actor"],
            field_name=m["field_name"], exposure_count=m["exposure_count"], anchor=anchors[0],
            refusal_anchored=bool(m.get("refusal_anchored"))))
    raise ValueError(f"unknown case kind {kind!r}")


def _val(x: Any) -> Any:
    return getattr(x, "value", x)


def signature(c: Any) -> tuple:
    if isinstance(c, dict):
        return (c.get("verdict"), c.get("reason"), c.get("violation_basis"), c.get("evidence_tier"))
    return (_val(c.verdict), c.reason, _val(c.violation_basis), _val(c.evidence_tier))


def to_dict(original: dict, res: Any) -> dict:
    """The original case with the decision fields of ``res``; everything else (measurements, ids) kept."""
    score_case(res)
    out = dict(original)
    out.update({
        "verdict": _val(res.verdict), "reason": res.reason,
        "violation_basis": _val(res.violation_basis), "evidence_tier": _val(res.evidence_tier),
        "anchors": [{"kind": a.kind, "source": _val(a.source), "operation": a.operation, "actor": a.actor,
                     "statuses": list(a.statuses), "detail": a.detail} for a in res.anchors],
        "confidence": res.confidence,
    })
    return out


# ---------------------------------------------------------------- bodies cut at 2000 characters


def repair_json(text: str) -> tuple[Any, bool]:
    """(content, truncated). A body cut by the log is closed after its last complete object, so the records it
    lists completely survive; one that cannot be repaired stays text."""
    try:
        return json.loads(text), False
    except (ValueError, TypeError):
        pass
    if len(text) < RESP_CAP:
        return text, False
    stack, in_str, esc, cuts = [], False, False, []
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            stack.append(ch)
        elif ch in "]}":
            if stack:
                stack.pop()
            if stack:
                cuts.append((i + 1, "".join(stack)))
    for pos, opened in reversed(cuts[-200:]):
        closing = "".join("]" if c == "[" else "}" for c in reversed(opened))
        try:
            return json.loads(text[:pos] + closing), True
        except ValueError:
            continue
    return text, True


def _obs(row: dict, body: Any = None) -> Observation:
    return Observation(probe=Probe(row["id"], row["actor"], row["method"], row["path"], query=row.get("query") or {}),
                       status_code=row.get("status"), body_text=row.get("resp") or "",
                       body_json=body if not isinstance(body, str) else None,
                       content_type="application/json" if not isinstance(body, str) else "",
                       operation_key=row.get("op"))


# ---------------------------------------------------------------- M1: uniform_non_subject recomputed


def rebuild_pool(rows: list[dict]) -> tuple[SeedPool, dict[str, Any]]:
    """The container-id index as the NOAUTH probe saw it: the grounding listings logged before the first ``fn:``
    probe (acquisition, pagination, query-scoped and dictionary listings), each listed id recorded under the
    listing's operation path for the actor that listed it, with the tool's own item and id extraction. Bodies cut
    at 2000 characters contribute their complete records only. ``seeds.json`` is not used: it keeps one owner per
    seed and also holds seeds added after the probe."""
    pool = SeedPool()
    first_fn = next((i for i, r in enumerate(rows) if str(r.get("id", "")).startswith("fn:")), len(rows))
    stats = Counter()
    for r in rows[:first_fn]:
        if r.get("tag") != "acquisition" or r["method"].upper() != "GET" or not 200 <= (r.get("status") or 0) < 300:
            continue
        if not str(r.get("id", "")).startswith(("acq:list:", "acq:page:", "acq_q:qlist:", "acq:rdict:")):
            continue
        body, cut = repair_json(r.get("resp") or "")
        if isinstance(body, str):
            stats["unparsed"] += 1
            continue
        stats["truncated"] += int(cut)
        collection = (r.get("op") or f"GET {r['path']}").partition(" ")[2]
        for item in extract_items(body):
            rid = extract_resource_id(item)
            if rid:
                pool.record_container_id(collection, r["actor"], str(rid))
                stats["ids"] += 1
        stats["rows"] += 1
    stats["first_fn_row"] = first_fn
    return pool, dict(stats)


def noauth_uniform(case: dict, rows_by_path: dict[str, list[dict]], pool: SeedPool) -> dict[str, Any]:
    """The NOAUTH shared-content check under the original rule and under M1, on the logged bodies."""
    path = case["operation"].split(" ", 1)[1]
    rows = rows_by_path.get(path, [])
    auth = [r for r in rows if r.get("tag") == "function_probe"]
    anon = [r for r in rows if r.get("tag") == "anon_probe"]
    truncated = False
    contents_auth, served = [], True
    for r in auth:
        st = r.get("status")
        if st is None or st >= 500:
            served = False
            break
        body, cut = repair_json(r.get("resp") or "")
        truncated |= cut
        o = _obs(r, body)
        if 200 <= st < 300 and not is_soft_error_obs(o):
            contents_auth.append(body)
        else:
            served = False
    contents_anon = []
    for r in anon:
        body, cut = repair_json(r.get("resp") or "")
        truncated |= cut
        contents_anon.append(body)
    markers = {m for m in pool.restricted_ids() if len(m) >= zp._MIN_MARKER_LEN}  # identity values not logged
    reproduced = len(anon) == 2
    orig = reproduced and served and zp.uniform_non_subject(contents_anon, contents_auth, markers, pool.shared_ids())
    m1 = reproduced and served and zp.uniform_non_subject(contents_anon, contents_auth, markers,
                                                          pool.shared_ids_in(path))
    logged = bool(case["measurements"].get("uniform_non_subject"))
    return {"logged": logged, "orig": bool(orig), "m1": bool(m1), "reconstructed": bool(orig) == logged,
            "truncated": truncated, "auth_samples": len(contents_auth),
            "auth_samples_logged": case["measurements"].get("authenticated_samples")}


# ---------------------------------------------------------------- M5: owner copy of the refused object


def owner_copy(case: dict, rows: list[dict]) -> tuple[Any, bool]:
    item, owner = case["measurements"]["refused_item"], case.get("owner")
    last = None
    for r in rows:
        if r["method"] == "GET" and r["path"] == item and r["actor"] == owner and 200 <= (r.get("status") or 0) < 300:
            body, cut = repair_json(r.get("resp") or "")
            if isinstance(body, dict):
                last = (body, cut)
    return last if last is not None else (None, False)


# ---------------------------------------------------------------- EvoMaster-style baselines


def _anon_names(actors: dict[str, Actor]) -> set[str]:
    return {"anonymous"} | {n for n, a in actors.items() if a.anonymous}


def _case(case_id: str, op: str, tester: str, reason: str, anchor: dict, rid: str | None = None,
          tags: tuple[str | None, str | None] = (None, None)) -> dict:
    return {"case_id": case_id, "operation": op, "tester": tester, "verdict": "VIOLATED", "reason": reason,
            "owner": None, "resource_id": rid, "violation_basis": "BEHAVIORAL_SCOPE", "evidence_tier": None,
            "anchors": [anchor], "measurements": {"evidence": [], "refused_tag": tags[0], "served_tag": tags[1]},
            "confidence": 0}


def f206_cases(rows: list[dict]) -> list[dict]:
    """F206 Missed Authorization Checks: one actor got 403 on one of DELETE/PUT/PATCH on a resolved path, and later a
    2xx on another of those verbs on the same path."""
    refused: dict[tuple[str, str], dict[str, dict]] = defaultdict(dict)
    out: dict[tuple[str, str, str], dict] = {}
    for r in rows:
        verb, st = r["method"].upper(), r.get("status")
        if verb not in WRITE_VERBS or st is None:
            continue
        key = (r["actor"], r["path"])
        if st == 403:
            refused[key].setdefault(verb, r)
        elif 200 <= st < 300:
            prior = [v for v in refused[key] if v != verb]
            if prior and (r["actor"], r["path"], verb) not in out:
                ref = refused[key][prior[0]]
                op = r.get("op") or f"{verb} {r['path']}"
                out[(r["actor"], r["path"], verb)] = _case(
                    f"f206:{op}:{r['path']}:{r['actor']}", op, r["actor"], "F206_MISSED_AUTHORIZATION_CHECK",
                    {"kind": "SERVER_REFUSAL", "source": "SERVER_REFUSAL",
                     "operation": ref.get("op") or f"{prior[0]} {r['path']}", "actor": r["actor"], "statuses": [403],
                     "detail": f"{prior[0]} {r['path']} 403 then {verb} {st}"}, r["path"], (ref.get("tag"), r.get("tag")))
    return list(out.values())


def f900_cases(rows: list[dict], actors: dict[str, Actor]) -> list[dict]:
    """F900 Ignore Anonymous: an endpoint (method and path template) where an authenticated actor got 401/403 while
    an unauthenticated request got a 2xx."""
    anon = _anon_names(actors)
    anon_ok: dict[str, dict] = {}
    auth_refused: dict[str, dict] = {}
    for r in rows:
        op, st = r.get("op") or f"{r['method'].upper()} {r['path']}", r.get("status")
        if st is None:
            continue
        if r["actor"] in anon and 200 <= st < 300:
            anon_ok.setdefault(op, r)
        elif r["actor"] not in anon and st in (401, 403):
            auth_refused.setdefault(op, r)
    out = []
    for op in sorted(set(anon_ok) & set(auth_refused)):
        ok, ref = anon_ok[op], auth_refused[op]
        out.append(_case(f"f900:{op}:{ok['actor']}", op, ok["actor"], "F900_IGNORE_ANONYMOUS",
                         {"kind": "SERVER_REFUSAL", "source": "SERVER_REFUSAL", "operation": op,
                          "actor": ref["actor"], "statuses": [ref["status"]],
                          "detail": f"{ref['actor']} {ref['status']} on {ref['path']}; anonymous {ok['status']}"},
                         tags=(ref.get("tag"), ok.get("tag"))))
    return out


# ---------------------------------------------------------------- cross-path share


def _tpath(op: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", op.partition(" ")[2].rstrip("/") or "/")


def path_class(case: dict) -> str:
    anchors = case.get("anchors") or []
    if not anchors:
        return "no_anchor"
    own = _tpath(case["operation"])
    return "same_path" if any(_tpath(a.get("operation") or "") == own for a in anchors) else "cross_path"


def f206_expressible(case: dict) -> bool:
    verb = case["operation"].partition(" ")[0].upper()
    if verb not in WRITE_VERBS:
        return False
    own = _tpath(case["operation"])
    for a in case.get("anchors") or []:
        averb = (a.get("operation") or "").partition(" ")[0].upper()
        if (_tpath(a.get("operation") or "") == own and averb in WRITE_VERBS and averb != verb
                and a.get("actor") == case["tester"] and 403 in (a.get("statuses") or [])):
            return True
    return False


# ---------------------------------------------------------------- Q-final: P1, NF, SID


_BEFORE_IDS = ("exp:w_before:", "exp:d_before:", "exp:pa_before:")
_SEED_ANCHOR_SOURCES = {"SERVER_REFUSAL", "LISTING_EXCLUSION", "CROSS_CHANNEL_DENIAL"}


def _parsed(row: dict) -> Any:
    body, _ = repair_json(row.get("resp") or "")
    return body


def _typed_copies(body: Any, stem: str, rid: str, depth: int = 0) -> list[dict]:
    """Dicts with primary id ``rid`` held under a key whose stem fits ``stem`` (``recipe``, ``recipe_data``)."""
    out: list[dict] = []
    if depth > 8:
        return out
    if isinstance(body, dict):
        for k, v in body.items():
            key_stem = normalize_stem(re.sub(r"(?i)[_-]?data$", "", str(k)))
            if isinstance(v, dict) and str(v.get("id")) == rid and stems_related(key_stem, stem):
                out.append(v)
            if isinstance(v, (dict, list)):
                out.extend(_typed_copies(v, stem, rid, depth + 1))
    elif isinstance(body, list):
        for v in body:
            out.extend(_typed_copies(v, stem, rid, depth + 1))
    return out


class QInputs:
    """Per-lab indexes for the Q-final guards, built once from ``requests.jsonl`` and ``seeds.json``."""

    def __init__(self, rows: list[dict], seeds: list[dict]) -> None:
        self.rows = rows
        self.seeds = seeds
        self.treated: dict[tuple[str, str], list[tuple[str, str, Any]]] = defaultdict(list)
        for i, r in enumerate(rows):
            st = r.get("status") or 0
            if r["method"].upper() == "GET" or not str(r.get("tag") or "").startswith("cell:") or not 200 <= st < 300:
                continue
            for j in range(i - 1, max(-1, i - 4), -1):
                b = rows[j]
                if b["method"].upper() == "GET" and str(b.get("id", "")).startswith(_BEFORE_IDS):
                    self.treated[(r.get("op") or "", r["actor"])].append((b["actor"], b["path"], b))
                    break
        self.owner_reads: dict[tuple[str, str], dict] = {}
        for r in rows:
            if r["method"].upper() == "GET" and 200 <= (r.get("status") or 0) < 300:
                self.owner_reads[(r["actor"], r["path"])] = r
        self.resources = [
            Resource(resource_id=str(s["resource_id"]), owner=s.get("owner") or "", operation_path=s["operation_path"],
                     item_path=s["item_path"], collection_path=s.get("collection_path"), parent_id=s.get("parent_id"),
                     parent_path=s.get("parent_path"))
            for s in seeds
        ]
        self.keyed = per_parent_keys(self.resources)
        self.seed_stems = {normalize_stem(r.collection_path) for r in self.resources if r.collection_path}
        self._ledger: list[Observation] | None = None
        self.rows_by_id: dict[str, list[dict]] = defaultdict(list)
        for r in rows:
            if str(r.get("id", "")).startswith("swap_"):
                self.rows_by_id[r["id"]].append(r)

    def ledger(self) -> list[Observation]:
        if self._ledger is None:
            out = []
            for r in self.rows:
                body: Any = None
                if r["method"].upper() == "GET" and 200 <= (r.get("status") or 0) < 300:
                    body = _parsed(r)
                out.append(_obs(r, body))
            self._ledger = out
        return self._ledger

    def owner_copy(self, seed: Resource) -> dict[str, Any] | None:
        """The owner's copy of the case object: its last 2xx item read, with the access fields the owner's own
        listing shows for it where the logged item body was cut before them (the live control read is whole)."""
        merged: dict[str, Any] = {}
        for r in self.rows:
            if r["actor"] != seed.owner or r["method"].upper() != "GET" or not 200 <= (r.get("status") or 0) < 300:
                continue
            if seed.collection_path and r["path"] == seed.collection_path:
                for item in extract_items(_parsed(r)) or ():
                    if isinstance(item, dict) and str(extract_resource_id(item)) == seed.resource_id:
                        merged.update(item)
        row = self.owner_reads.get((seed.owner, seed.item_path))
        body = _parsed(row) if row is not None else None
        if isinstance(body, dict):
            merged.update(body)
        if not set(access_signature(merged)) and seed.collection_path:
            # Still no access field: the copies of the object other responses embed under a key naming its type.
            stem = normalize_stem(seed.collection_path)
            for r in self.rows:
                if r["method"].upper() == "GET" and 200 <= (r.get("status") or 0) < 300 and seed.resource_id in (
                    r.get("resp") or ""
                ):
                    for copy in _typed_copies(_parsed(r), stem, seed.resource_id):
                        merged.update({k: v for k, v in copy.items() if k not in merged or merged[k] is None})
        return merged or None

    def seed_for(self, case: dict) -> Resource | None:
        path = case["operation"].partition(" ")[2]
        for res in self.resources:
            tpl = res.operation_path.rstrip("/")
            if res.resource_id == str(case.get("resource_id")) and res.owner == case.get("owner") and (
                path.rstrip("/") == tpl or path.startswith(tpl + "/")
            ):
                return res
        return None


def p1_evidence(case: dict, q: QInputs, actors: dict[str, Actor], allow_owner_field: bool) -> GridEvidence | None:
    """The grid evidence of ``case`` with the objects P1 compares, or None when the log does not show them."""
    m = case["measurements"]
    if m.get("action") not in ("WRITE", "DELETE"):
        return None
    seed = q.seed_for(case)
    treated = [(p, b) for o, p, b in q.treated.get((case["operation"], case["tester"]), []) if o == case.get("owner")]
    if seed is None or not treated or any(p == seed.item_path for p, _ in treated):
        return None
    ev = grid_evidence(case, actors, allow_owner_field)
    ev.resource = dataclasses.replace(seed, body=q.owner_copy(seed))
    access = {p: access_signature(_parsed(b), seed.owner) for p, b in treated}
    primary = dataclasses.replace(ev.measurements[0], instances=tuple(dict.fromkeys(p for p, _ in treated)),
                                  instance_access=access)
    extra = []
    for a in ev.anchors:
        if (a.source is not None and a.source.value in _SEED_ANCHOR_SOURCES
                and a.operation.upper().startswith("GET ")):
            extra.append(CellMeasurement(Cell(ActorSlot.TESTER, "BY_ID", StateChange.DEFAULT, Action.READ),
                                         a.actor, CellOutcome.WITHHELD, anchor=a, statuses=a.statuses,
                                         instances=(seed.item_path,)))
    ev.measurements = [primary, *ev.measurements[1:], *extra]
    return ev


def nf_drops_object_case(case: dict, q: QInputs) -> bool | None:
    """The 404 rule on one object-exposure case: True when fewer than ``MIN_REFUSALS`` refusals survive."""
    anchor = (case.get("anchors") or [{}])[0]
    if not any(s in (404, 410) for s in anchor.get("statuses") or ()):
        return None
    item, tester = case["measurements"]["refused_item"], case["tester"]
    ledger = q.ledger()
    kept = 0
    for i, r in enumerate(q.rows):
        if r["actor"] != tester or r["method"].upper() != "GET" or r["path"] != item:
            continue
        st = r.get("status")
        if st in (404, 410):
            kept += int(not_found_existence_proven(ledger, i))
        elif st in (401, 403) or ledger[i].is_refusal:
            kept += 1
    return kept < MIN_REFUSALS


def sid_drops_swap(case: dict, q: QInputs) -> bool | None:
    parts = case["case_id"].rsplit(":", 2)
    child, tester = parts[-2], parts[-1]
    path = case["operation"].partition(" ")[2]
    if (path.rstrip("/"), child) in q.keyed:
        return True
    def body(rid: str) -> Any:
        rows = [r for r in q.rows_by_id.get(rid, []) if r.get("op") == case["operation"]]
        return _parsed(rows[-1]) if rows else None
    ctrl = body(f"swap_ctrl:{case.get('owner')}:{child}")
    t1, t2 = body(f"swap_t1:{tester}:{child}"), body(f"swap_t2:{tester}:{child}")
    if any(b is None or isinstance(b, str) for b in (ctrl, t1, t2)):
        return None
    return not (obs_shares_values(ctrl, t1, anchor_id=child) and obs_shares_values(ctrl, t2, anchor_id=child))


def sid_drops_fk(case: dict, q: QInputs) -> bool | None:
    field = case["measurements"].get("fk_field")
    anchor = (case.get("anchors") or [{}])[0]
    if not field or not anchor.get("operation"):
        return None
    stem = normalize_stem(str(field))
    if stem in q.seed_stems:
        return False  # resolved by its own stem, not by the id-only fallback
    anchor_col = anchor["operation"].partition(" ")[2].rstrip("/")
    own_col = re.sub(r"/\{[^}]*\}$", "", case["operation"].partition(" ")[2].rstrip("/"))
    if anchor_col == own_col:
        return False  # a reference to the referencing collection itself (``parentId``)
    return not stems_related(stem, normalize_stem(anchor_col))


# ---------------------------------------------------------------- per lab


def op_key(operation: str) -> str:
    method, _, path = operation.partition(" ")
    return f"{method.upper()} {re.sub(r'{[^}]*}', '{}', path.rstrip('/') or '/')}"


def write_lab(out: Path, variant: str, run: str, lab: str, inp: dict, cases: list[dict]) -> None:
    rep = out / variant / inp["tag"] / lab / "rep1"
    art = rep / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    (art / "results.json").write_text(json.dumps(cases, indent=1), encoding="utf-8")
    man = inp["manifest"]
    (art / "manifest.json").write_text(json.dumps({
        "offline_variant": variant, "source_run": str(inp["art"]),
        "code_version": man.get("code_version"), "budget": man.get("budget"), "openapi_path": inp["spec_path"],
    }, indent=1), encoding="utf-8")
    cfg = {"target": {"openapi": inp["spec_path"]}, "actors": inp["public_actors"]}
    (rep / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")


def run_lab(run: str, lab: str, out: Path) -> dict[str, Any] | None:
    inp = lab_inputs(run, lab)
    if inp is None:
        return None
    rows = read_requests(inp["art"])
    actors, cases = inp["actors"], inp["results"]
    rows_by_path: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if r.get("tag") in ("function_probe", "anon_probe"):
            rows_by_path[r["path"]].append(r)
    pool, pool_stats = rebuild_pool(rows)
    seeds_rows = json.loads((inp["art"] / "seeds.json").read_text(encoding="utf-8"))
    q = QInputs(rows, seeds_rows)
    q_stats: Counter = Counter()
    spec = load_openapi(inp["spec_path"], trust_security=inp["spec_trusted"]) if inp["spec_path"] else None
    default_keys = spec.default_security_keys() if spec is not None else frozenset()
    observations = [_obs(r) for r in rows if r["method"].upper() == "GET" and r.get("status") in (401, 403)]
    obs_actors = dict(actors)
    obs_actors.setdefault("anonymous", Actor(name="anonymous", anonymous=True))

    # V-base replay and per-case inputs of the guards
    base: list[dict] = []
    mismatches = []
    noauth_info: dict[str, dict] = {}
    public_info: dict[str, dict] = {}
    for c in cases:
        res = replay(c, actors, inp["allow_owner_field"])
        if res is None or signature(res) != signature(c):
            mismatches.append({"case_id": c["case_id"], "logged": signature(c),
                               "replayed": signature(res) if res is not None else None})
        base.append(c)
        kind = c["case_id"].split(":", 1)[0]
        if kind == "noauth":
            info = noauth_uniform(c, rows_by_path, pool)
            info["default_security"] = c["operation"] in default_keys
            refusal = zp.observed_anonymous_refusal(spec, c["operation"], observations, obs_actors) if spec else None
            info["anonymous_refusal"] = None if refusal is None else {"operation": refusal.operation,
                                                                      "statuses": list(refusal.statuses)}
            info["_refusal"] = refusal
            noauth_info[c["case_id"]] = info
        elif kind == "object":
            body, cut = owner_copy(c, rows)
            public_info[c["case_id"]] = {"owner_copy_found": body is not None, "public": marks_public(body),
                                         "truncated": cut, "item": c["measurements"]["refused_item"]}

    per_variant: dict[str, Any] = {}
    index: dict[str, list[int]] = {}
    for variant, guards in VARIANTS.items():
        new_cases: list[dict] = []
        kept: list[int] = []
        for i, c in enumerate(base):
            kind = c["case_id"].split(":", 1)[0]
            cur = c
            if kind == "noauth" and guards & {"M1", "M3", "M4"}:
                info = noauth_info[c["case_id"]]
                ev = stage_evidence(c, "NOAUTH")
                if "M1" in guards and info["reconstructed"]:
                    ev = dataclasses.replace(ev, uniform_non_subject=info["m1"])
                if "M4" in guards:
                    ev = dataclasses.replace(ev, spec_security_default=info["default_security"])
                if "M3" in guards:
                    ev = dataclasses.replace(ev, require_observed_refusal=True, anonymous_refusal=info["_refusal"])
                res = adj.adjudicate_stage_probe(ev)
                cur = to_dict(c, res) if signature(res) != signature(c) or "M3" in guards else c
            if kind == "object" and "M5" in guards and public_info[c["case_id"]]["public"]:
                continue  # the oracle makes no event for a public object
            if "NF" in guards and kind == "object" and c.get("verdict") == "VIOLATED":
                drop = nf_drops_object_case(c, q)
                q_stats[f"nf_object_{drop}"] += variant == "Q-final"
                if drop:
                    continue
            if "SID" in guards and c.get("verdict") == "VIOLATED" and kind in ("swap", "fk"):
                drop = sid_drops_swap(c, q) if kind == "swap" else sid_drops_fk(c, q)
                q_stats[f"sid_{kind}_{drop}"] += variant == "Q-final"
                if drop:
                    continue  # the stage makes no case
            if "P1" in guards and kind == "grid" and cur.get("verdict") == "VIOLATED":
                ev = p1_evidence(cur, q, actors, inp["allow_owner_field"])
                q_stats[f"p1_checked_{ev is not None}"] += variant == "Q-final"
                if ev is not None:
                    res = adj.adjudicate_grid_evidence(ev)
                    if signature(res) != signature(cur):
                        cur = to_dict(cur, res)
            if "NF" in guards and kind == "grid" and cur.get("verdict") == "VIOLATED" and variant == "Q-final":
                q_stats["nf_grid_404_anchor"] += any(
                    s in (404, 410) for a in cur.get("anchors") or () for s in a.get("statuses") or ())
            if "M6" in guards and cur.get("verdict") == "VIOLATED":
                res = replay(cur, actors, inp["allow_owner_field"])
                if res is not None and adj.is_cross_route_read(res):
                    cur = to_dict(cur, adj.downgrade_cross_route_reads([res])[0])
            new_cases.append(cur)
            kept.append(i)
        if WRITE_ONLY is None or variant in WRITE_ONLY:
            write_lab(out, variant, run, lab, inp, new_cases)
        per_variant[variant] = new_cases
        index[variant] = kept

    f206, f900 = f206_cases(rows), f900_cases(rows, actors)
    for name, extra in (("B-F206", f206), ("B-F900", f900), ("B-F206+F900", f206 + f900)):
        if WRITE_ONLY is None or name in WRITE_ONLY:
            write_lab(out, name, run, lab, inp, extra)
        per_variant[name] = extra

    for info in noauth_info.values():
        info.pop("_refusal", None)
    return {"inp": inp, "variants": per_variant, "index": index, "mismatches": mismatches, "noauth": noauth_info,
            "object_public": public_info, "default_security_ops": len(default_keys), "pool": pool_stats,
            "q_final": dict(q_stats),
            "spec_ops": len(spec.operations) if spec is not None else None, "requests": len(rows)}


# ---------------------------------------------------------------- metrics


def violated(cases: list[dict]) -> list[dict]:
    return [c for c in cases if c.get("verdict") == "VIOLATED"]


def lab_metrics(r: dict) -> dict[str, Any]:
    base = dict(enumerate(r["variants"]["V-base"]))  # case ids repeat (one id per object, several testers)
    out: dict[str, Any] = {}
    for variant, cases in r["variants"].items():
        v = violated(cases)
        eps = sorted({op_key(c["operation"]) for c in v})
        row: dict[str, Any] = {"violated_cases": len(v), "violated_endpoints": len(eps)}
        if variant in VARIANTS:
            now = dict(zip(r["index"][variant], cases, strict=True))
            to_susp = [cid for cid, c in base.items() if c["verdict"] == "VIOLATED" and cid in now
                       and now[cid]["verdict"] == "SUSPECTED"]
            removed = [cid for cid, c in base.items() if c["verdict"] == "VIOLATED" and cid not in now]
            to_viol = [cid for cid, c in base.items() if c["verdict"] != "VIOLATED" and cid in now
                       and now[cid]["verdict"] == "VIOLATED"]
            other = [cid for cid, c in base.items() if c["verdict"] == "VIOLATED" and cid in now
                     and now[cid]["verdict"] not in ("VIOLATED", "SUSPECTED")]
            assert not other, (variant, other[:3])
            base_eps = {op_key(c["operation"]) for c in violated(list(base.values()))}
            row.update({
                "violated_to_suspected": len(to_susp), "violated_removed": len(removed), "to_violated": len(to_viol),
                "endpoints_lost": sorted(base_eps - set(eps)), "endpoints_gained": sorted(set(eps) - base_eps),
                "changed_endpoints": sorted({base[cid]["operation"] for cid in to_susp + removed + to_viol}),
                "changed_reasons": dict(Counter(now[cid]["reason"] for cid in to_susp)),
            })
        else:
            row["endpoints"] = eps
            row["tag_pairs"] = dict(Counter(f"{c['measurements'].get('refused_tag')}->{c['measurements'].get('served_tag')}"
                                            for c in cases))
            row["testers"] = dict(Counter(c["tester"] for c in cases))
        out[variant] = row
    bv = violated(r["variants"]["V-base"])
    out["_path_class"] = dict(Counter(path_class(c) for c in bv))
    out["_f206_expressible"] = sum(f206_expressible(c) for c in bv)
    out["_violated_reads"] = sum(c["operation"].upper().startswith("GET ") for c in bv)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--runs", default="dev9,r5,r6")
    ap.add_argument("--metrics", type=Path)
    ap.add_argument("--write-variants", default="", help="comma list; only these variants are written (all computed)")
    a = ap.parse_args()
    global WRITE_ONLY
    WRITE_ONLY = set(a.write_variants.split(",")) if a.write_variants else None
    for bad in (RUNS_ROOT / "pipefix", RUNS_ROOT / "v4-heldout-r5", RUNS_ROOT / "v4-heldout-r6"):
        assert not a.out.resolve().is_relative_to(bad.resolve()), "never write into a run folder"
    report: dict[str, Any] = {"code": str(WT), "variants": list(VARIANTS) + list(BASELINES), "runs": {}}
    for run in a.runs.split(","):
        tag, _, labs = RUNS[run]
        rr: dict[str, Any] = {"tag": tag, "labs": {}, "skipped": []}
        for lab in labs:
            r = run_lab(run, lab, a.out)
            if r is None:
                rr["skipped"].append(lab)
                print(f"[skip] {run} {lab}: artefacts incomplete", flush=True)
                continue
            m = lab_metrics(r)
            rr["labs"][lab] = {
                "commit": r["inp"]["commit"], "cases": len(r["inp"]["results"]), "requests": r["requests"],
                "replay_mismatches": r["mismatches"], "noauth": r["noauth"], "object_public": r["object_public"],
                "default_security_ops": r["default_security_ops"], "spec_ops": r["spec_ops"], "pool": r["pool"],
                "q_final_inputs": r["q_final"],
                "metrics": m,
            }
            print(f"[ok] {run} {lab}: cases={len(r['inp']['results'])} mismatches={len(r['mismatches'])} "
                  f"V-base viol={m['V-base']['violated_cases']}/{m['V-base']['violated_endpoints']}", flush=True)
        report["runs"][run] = rr
    if a.metrics:
        a.metrics.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")


if __name__ == "__main__":
    main()
