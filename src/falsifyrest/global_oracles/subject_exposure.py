"""Passive subject-scoped data exposure oracle with selective-disclosure guards.

Strictly passive: operates only over already-recorded ``Observation`` objects (zero HTTP I/O).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from falsifyrest.priors.vocabulary import ADMIN_ROLE_WORDS, USER_DIRECTORY_NOUNS
from falsifyrest.substrate.models import Actor, Anchor, Observation, ScopeEvidenceSource

MIN_VALUE_LENGTH = 6

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-().]{7,18}[0-9]$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TOKEN_RE = re.compile(r"^(eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}|(sk|pk|tok|key|secret|pat)_[A-Za-z0-9_-]{8,})$")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?)?$")


def _is_admin_role(role: str) -> bool:
    low = role.lower()
    return any(w in low for w in ADMIN_ROLE_WORDS)


def _is_user_directory_op(op_key: str) -> bool:
    """True when the operation path targets a user/member directory resource."""
    parts = op_key.split(" ", 1)
    path = parts[1] if len(parts) == 2 else parts[0]
    segs = [s.lower() for s in path.split("/") if s and not (s.startswith("{") and s.endswith("}"))]
    return bool(segs) and segs[-1] in USER_DIRECTORY_NOUNS


@dataclass(frozen=True)
class SubjectExposureEvent:
    """Detected cross-actor exposure of a subject's private sensitive datum."""

    operation: str
    tester: str
    subject_actor: str
    field_name: str
    exposure_count: int
    anchor: Anchor
    refusal_anchored: bool = False


def is_sensitive_value(value: str) -> bool:
    """Classify value sensitivity by shape only (never by guessing field names)."""
    val = value.strip()
    if len(val) < MIN_VALUE_LENGTH or _ISO_TS_RE.match(val):
        return False
    return bool(
        _EMAIL_RE.match(val)
        or _PHONE_RE.match(val)
        or _UUID_RE.match(val)
        or _TOKEN_RE.match(val)
    )


def _walk_strings(obj: Any, *, prefix: str = "", _depth: int = 0) -> list[tuple[str, str]]:
    if _depth > 10 or obj is None:
        return []
    if isinstance(obj, str):
        v = obj.strip()
        return [(prefix, v)] if len(v) >= MIN_VALUE_LENGTH else []
    if isinstance(obj, dict):
        out: list[tuple[str, str]] = []
        for k, v in obj.items():
            out.extend(_walk_strings(v, prefix=str(k), _depth=_depth + 1))
        return out
    if isinstance(obj, list):
        out = []
        for item in obj:
            out.extend(_walk_strings(item, prefix=prefix, _depth=_depth + 1))
        return out
    return []


def _sent_strings(obs: Observation) -> set[str]:
    vals: set[str] = set()
    for part in obs.probe.path.split("/"):
        if len(part) >= MIN_VALUE_LENGTH:
            vals.add(part)
    for v in obs.probe.query.values():
        if isinstance(v, str) and len(v) >= MIN_VALUE_LENGTH:
            vals.add(v)
    if obs.probe.body is not None:
        for _, v in _walk_strings(obs.probe.body):
            vals.add(v)
    return vals


def analyze_subject_exposure(
    *,
    observations: list[Observation],
    actors: dict[str, Actor],
    identity_values: dict[str, frozenset[str]] | None = None,
    server_roles: dict[str, str] | None = None,
    verified_principals: dict[str, str] | None = None,
    min_exposures: int = 2,
) -> list[SubjectExposureEvent]:
    """Detect sensitive subject-scoped values leaking to other actors with anti-FP guards."""
    id_vals = identity_values or {}
    roles_map = server_roles or {}
    principals_map = verified_principals or {}
    # 1. Values ever exposed to anonymous are public -> never subject-private.
    public_values: set[str] = set()
    for obs in observations:
        if obs.probe.actor == "anonymous" and obs.is_2xx and obs.is_json:
            for _, v in _walk_strings(obs.body_json):
                public_values.add(v)

    # 2. Values each actor sent in requests (knowledge guard: don't flag values tester injected).
    actor_sent: dict[str, set[str]] = defaultdict(set)
    for obs in observations:
        actor_sent[obs.probe.actor] |= _sent_strings(obs)

    # 3. Discover subject-scoped values from (a) /me identity values and (b) pairwise-disjoint GET channels.
    # subject_of[val] -> (subject_actor, field_name, source_target)
    subject_of: dict[str, tuple[str, str, str]] = {}

    for actor_name, vals in id_vals.items():
        for v in vals:
            if v not in public_values and is_sensitive_value(v):
                subject_of[v] = (actor_name, "identity", "GET /me")

    # Check 0-param GET targets read by >= 2 authenticated actors for pairwise-disjoint field value sets.
    channel_values: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for obs in observations:
        if not obs.is_2xx or not obs.is_json or obs.is_html:
            continue
        if obs.probe.method.upper() != "GET" or obs.probe.actor not in actors or actors[obs.probe.actor].anonymous:
            continue
        target = obs.probe.path.split("?", 1)[0]
        for fname, val in _walk_strings(obs.body_json):
            if val not in public_values and is_sensitive_value(val):
                channel_values[(target, fname)][obs.probe.actor].add(val)

    for (target, fname), by_actor in channel_values.items():
        if len(by_actor) < 2:
            continue
        # Verify pairwise disjointness across actors
        seen_vals: set[str] = set()
        disjoint = True
        for actor_vals in by_actor.values():
            if seen_vals & actor_vals:
                disjoint = False
                break
            seen_vals |= actor_vals
        if not disjoint:
            continue
        for actor_name, actor_vals in by_actor.items():
            for val in actor_vals:
                subject_of.setdefault(val, (actor_name, fname, f"GET {target}"))

    if not subject_of:
        return []

    # 4. Track per-target disclosures & withholdings for selective-disclosure counterevidence!
    # disclosed[(val, target)] -> set of non-owner actors who received val on target
    # withheld[(val, target)] -> set of non-owner actors who got non-empty 2xx on target WITHOUT val
    disclosed: dict[tuple[str, str], set[str]] = defaultdict(set)
    withheld: dict[tuple[str, str], set[str]] = defaultdict(set)
    # Track exposures: exposures[(op_key, tester, subject, fname, val)] -> list[Observation]
    exposures: dict[tuple[str, str, str, str, str], list[Observation]] = defaultdict(list)
    # Track refusals on the source target for optional field-level refusal anchoring (GET only).
    refusals_on_source: dict[tuple[str, str], list[int]] = defaultdict(list)
    get_2xx_on_source: set[tuple[str, str]] = set()
    # Track per-operation authenticated refusals and 2xx actors for empirical RBAC/ACL gating
    op_auth_refused: dict[str, set[str]] = defaultdict(set)
    op_auth_2xx: dict[str, set[str]] = defaultdict(set)

    for obs in observations:
        actor = obs.probe.actor
        if actor not in actors or actors[actor].anonymous:
            continue
        method = obs.probe.method.upper()
        op_key = obs.operation_key or f"{method} {obs.probe.path.split('?', 1)[0]}"
        target = obs.probe.path.split("?", 1)[0]

        if obs.is_refusal and obs.status_code is not None:
            if method == "GET":
                refusals_on_source[(actor, f"GET {target}")].append(obs.status_code)
            op_auth_refused[op_key].add(actor)
            continue

        if not obs.is_2xx or not obs.is_json or obs.is_html or obs.probe.tag in ("identity", "cleanup"):
            continue
        if method == "GET":
            get_2xx_on_source.add((actor, f"GET {target}"))
        op_auth_2xx[op_key].add(actor)
        dumped = json.dumps(obs.body_json, ensure_ascii=False)
        for val, (subj, fname, source_target) in subject_of.items():
            if actor == subj:
                continue
            if principals_map.get(actor) and principals_map.get(actor) == principals_map.get(subj):
                continue
            if val in actor_sent[actor]:
                continue
            if op_key == source_target:
                continue
            if val in dumped:
                disclosed[(val, target)].add(actor)
                exposures[(op_key, actor, subj, fname, val)].append(obs)
            else:
                withheld[(val, target)].add(actor)

    # 5. Apply selective-disclosure guard and emit SubjectExposureEvent records.
    events: list[SubjectExposureEvent] = []
    for (op_key, tester, subj, fname, val), obs_list in exposures.items():
        # Selective-disclosure guard: if on some target X tester received val while another non-owner
        # received X without val, AND tester was never withheld val on any target serving val to non-owners,
        # treat as intentional role-differentiated disclosure (e.g. Admin viewing colleague emails).
        targets_with_val = [t for (v, t), readers in disclosed.items() if v == val and tester in readers]
        selective_side = any(bool(withheld.get((val, t))) for t in targets_with_val)
        never_withheld = not any(tester in withheld.get((val, t), set()) for (v, t) in disclosed if v == val)
        if selective_side and never_withheld:
            continue

        _, _, source_target = subject_of[val]
        ref_statuses = tuple(refusals_on_source.get((tester, source_target), ()))
        refusal_anchored = len(ref_statuses) >= 2 and (tester, source_target) not in get_2xx_on_source

        # Administrative RBAC guard: an admin/super/root/host actor reading user/account metadata
        # (or an admin's creator/author email appearing on an authorized resource) without a server
        # refusal is expected RBAC metadata visibility, not a non-refusal privacy leak.
        # Check configured Actor.role, Actor.name, and server_role so UUID/boolean server roles
        # or minimal configs cannot mask an admin principal.
        tester_is_admin = (
            _is_admin_role(actors[tester].role)
            or _is_admin_role(tester)
            or _is_admin_role(roles_map.get(tester) or "")
        )
        subj_cfg_role = actors[subj].role if subj in actors else ""
        subj_is_admin = (
            _is_admin_role(subj_cfg_role)
            or _is_admin_role(subj)
            or _is_admin_role(roles_map.get(subj) or "")
        )
        if not refusal_anchored and tester_is_admin:
            continue
        if not refusal_anchored and subj_is_admin and not _TOKEN_RE.match(val):
            continue

        # Empirical RBAC/ACL gate guard: if the server actively refused at least one other
        # authenticated actor on this operation (401/403) while authorizing `tester` (2xx),
        # treat non-token metadata visibility as role/ACL-authorized rather than a non-refusal leak.
        if (
            not refusal_anchored
            and not _TOKEN_RE.match(val)
            and bool(op_auth_refused.get(op_key))
        ):
            continue

        tester_tenant = actors[tester].tenant
        subj_tenant = actors[subj].tenant if subj in actors else None
        # Universal user-directory guard: in a single-instance app (no declared cross-tenant
        # boundary between tester and subject), a user/member directory endpoint that returns
        # 2xx to every authenticated actor (zero refusals) is an intentional workspace directory.
        auth_actor_count = sum(1 for a in actors.values() if not a.anonymous)
        explicit_cross_tenant = (
            tester_tenant is not None and subj_tenant is not None and tester_tenant != subj_tenant
        )
        if (
            not refusal_anchored
            and not _TOKEN_RE.match(val)
            and not explicit_cross_tenant
            and _is_user_directory_op(op_key)
            and auth_actor_count >= 2
            and len(op_auth_2xx.get(op_key, set())) >= auth_actor_count
        ):
            continue

        # Collaboration/sharing filter guard: if on the same target another subject's datum
        # WAS disclosed to some non-owner reader AND withheld from `tester`, that proves the
        # server is actively filtering `target` by group/collaboration scope and intentionally
        # included `subj`'s item for `tester`.
        if not refusal_anchored and not _TOKEN_RE.match(val):
            target_filtered_for_tester = any(
                tester in w_actors and bool(disclosed.get((other_val, t)))
                for (other_val, t), w_actors in withheld.items()
                if other_val != val and t in targets_with_val
            )
            if target_filtered_for_tester:
                continue

        # Bare UUID foreign keys (e.g. userId/creatorId on shared collections) are routine
        # referential metadata unless backed by a field-channel server refusal; without a
        # refusal, require PII (email/phone) or a secret token.
        if not refusal_anchored and _UUID_RE.match(val) and not _TOKEN_RE.match(val):
            continue

        # Same-tenant directory guard: teammates sharing an explicit tenant routinely see each other's
        # email/UUID metadata in shared workspaces; without a server refusal, only flag secret tokens.
        if (
            not refusal_anchored
            and tester_tenant is not None
            and tester_tenant == subj_tenant
            and not _TOKEN_RE.match(val)
        ):
            continue

        if not refusal_anchored and len(obs_list) < min_exposures:
            # Still record single exposure as SUSPECTED downstream via adjudicator
            pass

        if refusal_anchored:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.FIELD_CHANNEL_DENIAL,
                operation=source_target,
                actor=tester,
                statuses=ref_statuses,
                detail=f"Refused {source_target} but received subject {subj}'s datum ({fname}) via {op_key}",
            )
        else:
            anchor = Anchor(
                kind="SUBJECT_SCOPED",
                source=ScopeEvidenceSource.SUBJECT_SCOPED_EXPOSURE,
                operation=source_target,
                actor=tester,
                statuses=tuple(o.status_code for o in obs_list if o.status_code is not None),
                detail=f"Subject {subj}'s sensitive datum ({fname}) from {source_target} exposed to {tester} via {op_key}",
            )
        events.append(
            SubjectExposureEvent(
                operation=op_key,
                tester=tester,
                subject_actor=subj,
                field_name=fname,
                exposure_count=len(obs_list),
                anchor=anchor,
                refusal_anchored=refusal_anchored,
            )
        )

    return events
