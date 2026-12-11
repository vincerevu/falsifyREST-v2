"""Passive Role x Operation formal-concept lattice for function-level (BFLA) anomalies.

Strictly passive: operates only over already-recorded ``Observation`` objects (zero HTTP I/O).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from falsifyrest.substrate.models import Actor, Anchor, Observation, ScopeEvidenceSource

_SELF_OR_AUTH_RE = re.compile(r"(?i)/(me|self|whoami|profile|userinfo|login|logout|auth|token|refresh)(/|$)")
_SECRET_VALUE_RE = re.compile(r"^(eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}|(sk|pk|tok|key|secret)_[A-Za-z0-9_-]{8,})$")
_SOFT_REFUSAL_PHRASES: tuple[str, ...] = (
    "insufficient permission",
    "permission denied",
    "not authorized",
    "unauthorized",
    "forbidden",
    "access denied",
    "not allowed",
)
_NON_RECORD_SUBPATHS: frozenset[str] = frozenset(
    {"health", "ping", "status", "version", "info", "me", "self", "schema", "count", "summary", "metrics"}
)
_COLLECTION_ENVELOPE_KEYS: tuple[str, ...] = ("items", "data", "results", "records", "entries", "rows")
_META_ONLY_KEYS: frozenset[str] = frozenset(
    {"total", "count", "page", "limit", "offset", "status", "ok", "success", "message", "messages", "pagination"}
)


@dataclass(frozen=True)
class RoleAnomaly:
    """Detected role-level (BFLA) anomaly from the passive Role x Operation lattice."""

    kind: str  # ROLE_LATTICE_INVERSION | ROLE_CHANNEL_DENIAL | ROLE_CONCEPT_SPLIT
    operation: str
    allowed_group: str
    refused_group: str
    tenant: str
    witness_operations: tuple[str, ...]
    anchor: Anchor
    repeated_refusals: int
    tester_actor: str


def _operation_family(operation_key: str) -> str:
    """Static path prefix before the first ``{param}`` segment (e.g. ``/api/admin``)."""
    path = operation_key.split(" ", 1)[1] if " " in operation_key else operation_key
    parts = [seg for seg in path.strip("/").split("/") if seg]
    static: list[str] = []
    for seg in parts:
        if seg.startswith("{") and seg.endswith("}"):
            break
        static.append(seg)
    if len(static) > 1 and not any(seg.startswith("{") for seg in parts):
        # For 0-param operations like /api/admin/audit vs /api/admin/settings, share parent prefix /api/admin.
        return "/" + "/".join(static[:-1])
    return "/" + "/".join(static) if static else "/"


def _is_self_or_auth(operation_key: str) -> bool:
    path = operation_key.split(" ", 1)[1] if " " in operation_key else operation_key
    return bool(_SELF_OR_AUTH_RE.search(path))


def _is_soft_auth_refusal(obs: Observation) -> bool:
    """Detect HTTP 2xx JSON envelopes explicitly signaling an authorization refusal."""
    if not obs.is_2xx or obs.is_html or not isinstance(obs.body_json, dict):
        return False
    body = obs.body_json
    is_error_envelope = str(body.get("status", "")).lower() == "error" or body.get("success") is False
    if not is_error_envelope:
        return False
    for key in _COLLECTION_ENVELOPE_KEYS:
        val = body.get(key)
        if isinstance(val, list) and val:
            return False
    msg_parts = [
        str(body.get(k, ""))
        for k in ("messages", "message", "error", "detail")
        if body.get(k) is not None
    ]
    joined = " ".join(msg_parts).lower()
    return any(phrase in joined for phrase in _SOFT_REFUSAL_PHRASES)


def _is_allow(obs: Observation) -> bool:
    if not obs.is_2xx or obs.is_html:
        return False
    if obs.probe.method.upper() == "GET" and obs.status_code == 204:
        return False
    # Reject application-level error envelopes returned with HTTP 200 (e.g. validation or auth errors)
    if isinstance(obs.body_json, dict):
        if str(obs.body_json.get("status", "")).lower() == "error" or obs.body_json.get("success") is False:
            return False
    return True


def _has_non_empty_records(obs: Observation) -> bool:
    """Return True iff ``obs`` is a non-error JSON 2xx response containing actual non-empty record data."""
    if not _is_allow(obs) or not obs.is_json:
        return False
    body = obs.body_json
    if isinstance(body, list):
        return len(body) > 0
    if isinstance(body, dict):
        if str(body.get("status", "")).lower() == "error" or body.get("success") is False:
            return False
        for key in _COLLECTION_ENVELOPE_KEYS:
            if key in body:
                val = body[key]
                if isinstance(val, list):
                    return len(val) > 0
                if isinstance(val, dict):
                    return len(val) > 0
        list_vals = [v for v in body.values() if isinstance(v, list)]
        if list_vals:
            return any(len(v) > 0 for v in list_vals)
        non_meta = {k: v for k, v in body.items() if k.lower() not in _META_ONLY_KEYS and v not in (None, "", [], {})}
        return bool(non_meta)
    return False


def _secret_strings(obj: Any, *, _depth: int = 0) -> set[str]:
    if _depth > 8 or obj is None:
        return set()
    if isinstance(obj, str):
        val = obj.strip()
        return {val} if len(val) >= 10 and _SECRET_VALUE_RE.match(val) else set()
    if isinstance(obj, dict):
        out: set[str] = set()
        for v in obj.values():
            out |= _secret_strings(v, _depth=_depth + 1)
        return out
    if isinstance(obj, list):
        out = set()
        for item in obj:
            out |= _secret_strings(item, _depth=_depth + 1)
        return out
    return set()


def analyze_role_lattice(
    *,
    observations: list[Observation],
    actors: dict[str, Actor],
    server_roles: dict[str, str] | None = None,
    min_refusals: int = 2,
    min_order_witnesses: int = 2,
) -> list[RoleAnomaly]:
    """Derive per-tenant Role x Operation cells and detect BFLA inversions & channel leaks."""
    roles_map = server_roles or {}

    # Filter out anonymous, identity/cleanup tags, and dead credentials (actors with zero 2xx).
    alive_actors = {obs.probe.actor for obs in observations if _is_allow(obs)}
    valid_obs = [
        obs
        for obs in observations
        if obs.operation_key
        and obs.probe.actor in alive_actors
        and obs.probe.actor in actors
        and not actors[obs.probe.actor].anonymous
        and obs.probe.tag not in ("identity", "cleanup")
        and not _is_self_or_auth(obs.operation_key)
    ]
    if not valid_obs:
        return []

    has_any_tenant = any(a.tenant is not None for a in actors.values() if not a.anonymous)

    def group_of(actor_name: str) -> tuple[str, str] | None:
        a = actors[actor_name]
        tenant = a.tenant if a.tenant is not None else ("SINGLE_TENANT" if not has_any_tenant else None)
        if tenant is None:
            return None
        role = roles_map.get(actor_name) or a.role
        return (tenant, role.lower())

    # Group observations by tenant and concrete target to filter object-owner refusals (BOLA noise).
    # target_outcomes[(tenant, op_key, concrete_path)][group] -> list[(actor, status_kind, obs)]
    by_tenant_target: dict[tuple[str, str, str], dict[str, list[tuple[str, str, Observation]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    actors_in_group: dict[tuple[str, str], set[str]] = defaultdict(set)

    for obs in valid_obs:
        grp = group_of(obs.probe.actor)
        if grp is None:
            continue
        tenant, role = grp
        actors_in_group[(tenant, role)].add(obs.probe.actor)
        kind = "REFUSE" if (obs.is_refusal or _is_soft_auth_refusal(obs)) else ("ALLOW" if _is_allow(obs) else "OTHER")
        if kind == "OTHER":
            continue
        concrete = obs.probe.path.split("?", 1)[0]
        by_tenant_target[(tenant, obs.operation_key or "", concrete)][role].append((obs.probe.actor, kind, obs))

    # Build per-tenant matrix: cells[tenant][(role, op_key)] -> "ALLOW" | "REFUSE" | "MIXED"
    role_refusals: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    role_allows: dict[tuple[str, str, str], list[Observation]] = defaultdict(list)

    for (tenant, op_key, _concrete), role_map in by_tenant_target.items():
        has_path_param = "{" in op_key
        for role, entries in role_map.items():
            allow_obs = [o for _, k, o in entries if k == "ALLOW"]
            refuse_obs = [o for _, k, o in entries if k == "REFUSE"]
            if allow_obs:
                role_allows[(tenant, role, op_key)].extend(allow_obs)
            if refuse_obs and not allow_obs:
                # Verify another group in the same tenant got through on this exact target.
                other_passing_actors = {
                    act
                    for other_role, other_entries in role_map.items()
                    if other_role != role
                    for act, k, _ in other_entries
                    if k == "ALLOW"
                }
                # For object-scoped paths, require >=2 passing actors to avoid confusing single-owner BOLA with role.
                min_other = 2 if has_path_param else 1
                if len(other_passing_actors) >= min_other:
                    for o in refuse_obs:
                        if o.status_code is not None:
                            role_refusals[(tenant, role, op_key)].append(o.status_code)

    tenants = {t for (t, _, _) in (*role_allows.keys(), *role_refusals.keys())}
    anomalies: list[RoleAnomaly] = []

    for tenant in sorted(tenants):
        ops = sorted({op for (t, _, op) in (*role_allows.keys(), *role_refusals.keys()) if t == tenant})
        roles = sorted({r for (t, r, _) in (*role_allows.keys(), *role_refusals.keys()) if t == tenant})
        if len(roles) < 2:
            continue

        cell: dict[tuple[str, str], str] = {}
        for r in roles:
            for op in ops:
                has_a = bool(role_allows.get((tenant, r, op)))
                has_r = bool(role_refusals.get((tenant, r, op)))
                if has_a and not has_r:
                    cell[(r, op)] = "ALLOW"
                elif has_r and not has_a:
                    cell[(r, op)] = "REFUSE"
                elif has_a and has_r:
                    cell[(r, op)] = "MIXED"

        ops_by_family: dict[str, list[str]] = defaultdict(list)
        for op in ops:
            ops_by_family[_operation_family(op)].append(op)

        # 1. Leave-one-out ROLE_LATTICE_INVERSION
        for fam, fam_ops in ops_by_family.items():
            _ = fam
            if len(fam_ops) < 2:
                continue
            for target_op in fam_ops:
                other_ops = [w for w in fam_ops if w != target_op]
                for high in roles:
                    for low in roles:
                        if high == low:
                            continue
                        # Suspect inversion on target_op: low ALLOWED while high REFUSED
                        if cell.get((low, target_op)) != "ALLOW" or cell.get((high, target_op)) != "REFUSE":
                            continue
                        # Check leave-one-out order on other_ops in the same family: high > low
                        witnesses = [
                            w for w in other_ops if cell.get((high, w)) == "ALLOW" and cell.get((low, w)) == "REFUSE"
                        ]
                        counter = [
                            w for w in other_ops if cell.get((low, w)) == "ALLOW" and cell.get((high, w)) == "REFUSE"
                        ]
                        if len(witnesses) < min_order_witnesses or counter:
                            continue
                        statuses = tuple(role_refusals[(tenant, high, target_op)])
                        if len(statuses) < 1:
                            continue
                        tester_actor = role_allows[(tenant, low, target_op)][0].probe.actor
                        anchor = Anchor(
                            kind="ROLE_REFUSAL",
                            source=ScopeEvidenceSource.ROLE_LATTICE_INVERSION,
                            operation=target_op,
                            actor=tester_actor,
                            statuses=statuses,
                            detail=(
                                f"Role {low!r} allowed on {target_op} while higher role {high!r} refused "
                                f"(witnesses: {', '.join(witnesses)})"
                            ),
                        )
                        anomalies.append(
                            RoleAnomaly(
                                kind="ROLE_LATTICE_INVERSION",
                                operation=target_op,
                                allowed_group=low,
                                refused_group=high,
                                tenant=tenant,
                                witness_operations=tuple(witnesses),
                                anchor=anchor,
                                repeated_refusals=len(statuses),
                                tester_actor=tester_actor,
                            )
                        )

        # 2. Same-family ROLE_CHANNEL_DENIAL (role refused GET o', but another GET o returns its secret/item)
        emitted_channel_denials: set[tuple[str, str]] = set()
        for fam_ops in ops_by_family.values():
            get_ops = [op for op in fam_ops if op.startswith("GET ")]
            if len(get_ops) < 2:
                continue
            for role in roles:
                refused_gets = [op for op in get_ops if cell.get((role, op)) == "REFUSE"]
                allowed_gets = [op for op in get_ops if cell.get((role, op)) == "ALLOW"]
                for r_op in refused_gets:
                    r_statuses = tuple(role_refusals[(tenant, role, r_op)])
                    if len(r_statuses) < min_refusals:
                        continue
                    # Collect secret strings served by r_op to other roles
                    protected_secrets: set[str] = set()
                    for other_role in roles:
                        if other_role == role:
                            continue
                        for o in role_allows.get((tenant, other_role, r_op), ()):
                            protected_secrets |= _secret_strings(o.body_json)
                    if not protected_secrets:
                        continue
                    for a_op in allowed_gets:
                        a_obs = role_allows.get((tenant, role, a_op), ())
                        leaked = [
                            s
                            for s in protected_secrets
                            if any(s in json.dumps(o.body_json, ensure_ascii=False) for o in a_obs if o.is_json)
                        ]
                        if not leaked:
                            continue
                        tester_actor = a_obs[0].probe.actor
                        emitted_channel_denials.add((role, a_op))
                        anchor = Anchor(
                            kind="ROLE_REFUSAL",
                            source=ScopeEvidenceSource.ROLE_CHANNEL_DENIAL,
                            operation=r_op,
                            actor=tester_actor,
                            statuses=r_statuses,
                            detail=f"Role {role!r} refused {r_op} but received protected secret via {a_op}",
                        )
                        anomalies.append(
                            RoleAnomaly(
                                kind="ROLE_CHANNEL_DENIAL",
                                operation=a_op,
                                allowed_group=role,
                                refused_group=role,
                                tenant=tenant,
                                witness_operations=(r_op,),
                                anchor=anchor,
                                repeated_refusals=len(r_statuses),
                                tester_actor=tester_actor,
                            )
                        )

        # 3. Same-concept ROLE_CONCEPT_SPLIT:
        #    (a) role refused on parent 0-param GET <base>, not allowed on GET <base>/{id},
        #        yet allowed with non-empty records on child GET <base>/<subpath> or GET <base>/{param}/<subpath>.
        #    (b) role refused on parent 0-param GET <base> (read denied), yet allowed on 0-param POST <base>[/<subpath>].
        zero_param_gets = [op for op in ops if op.startswith("GET ") and "{" not in op]
        child_gets = [op for op in ops if op.startswith("GET ")]
        zero_param_posts = [op for op in ops if op.startswith("POST ") and "{" not in op]
        emitted_splits: set[tuple[str, str]] = set()
        for role in roles:
            for r_op in zero_param_gets:
                if cell.get((role, r_op)) != "REFUSE":
                    continue
                r_statuses = tuple(role_refusals[(tenant, role, r_op)])
                if len(r_statuses) < min_refusals:
                    continue
                base_path = r_op[4:].rstrip("/")
                if not base_path:
                    continue
                # Skip if this role is allowed to read individual items under base_path/{...}.
                has_item_allow = any(
                    op.startswith(f"GET {base_path}/")
                    and "{" in op[len(f"GET {base_path}/") :]
                    and "/" not in op[len(f"GET {base_path}/") :].strip("/")
                    and cell.get((role, op)) == "ALLOW"
                    for op in ops
                )
                if not has_item_allow:
                    for a_op in child_gets:
                        if a_op == r_op or (role, a_op) in emitted_channel_denials or (role, a_op) in emitted_splits:
                            continue
                        if cell.get((role, a_op)) != "ALLOW":
                            continue
                        a_path = a_op[4:].rstrip("/")
                        if not a_path.startswith(base_path + "/"):
                            continue
                        tail = a_path[len(base_path) + 1 :]
                        tail_parts = [p for p in tail.split("/") if p]
                        # Accept either <base>/<static_subpath> or <base>/{param}/<static_subpath> (never <base>/{id})
                        if len(tail_parts) == 1:
                            subpath = tail_parts[0]
                            if subpath.startswith("{"):
                                continue
                        elif len(tail_parts) == 2 and tail_parts[0].startswith("{") and not tail_parts[1].startswith("{"):
                            subpath = tail_parts[1]
                        else:
                            continue
                        if subpath.lower() in _NON_RECORD_SUBPATHS:
                            continue
                        a_obs = role_allows.get((tenant, role, a_op), ())
                        if not any(_has_non_empty_records(o) for o in a_obs):
                            continue
                        tester_actor = a_obs[0].probe.actor
                        emitted_splits.add((role, a_op))
                        anchor = Anchor(
                            kind="ROLE_REFUSAL",
                            source=ScopeEvidenceSource.ROLE_CONCEPT_SPLIT,
                            operation=r_op,
                            actor=tester_actor,
                            statuses=r_statuses,
                            detail=(
                                f"Role {role!r} refused parent collection {r_op} "
                                f"but received non-empty records via child endpoint {a_op}"
                            ),
                        )
                        anomalies.append(
                            RoleAnomaly(
                                kind="ROLE_CONCEPT_SPLIT",
                                operation=a_op,
                                allowed_group=role,
                                refused_group=role,
                                tenant=tenant,
                                witness_operations=(r_op,),
                                anchor=anchor,
                                repeated_refusals=len(r_statuses),
                                tester_actor=tester_actor,
                            )
                        )

                # (b) Read-refused / Write-allowed on same 0-param concept (e.g. GET <base> 403, POST <base>[/<subpath>] 2xx)
                for p_op in zero_param_posts:
                    if (role, p_op) in emitted_splits or cell.get((role, p_op)) != "ALLOW":
                        continue
                    p_path = p_op[5:].rstrip("/")
                    if p_path != base_path:
                        if not p_path.startswith(base_path + "/"):
                            continue
                        p_sub = p_path[len(base_path) + 1 :]
                        if "/" in p_sub or p_sub.lower() in _NON_RECORD_SUBPATHS:
                            continue
                    p_obs = role_allows.get((tenant, role, p_op), ())
                    if not p_obs or not any(_has_non_empty_records(o) or o.status_code == 201 for o in p_obs):
                        continue
                    tester_actor = p_obs[0].probe.actor
                    emitted_splits.add((role, p_op))
                    anchor = Anchor(
                        kind="ROLE_REFUSAL",
                        source=ScopeEvidenceSource.ROLE_CONCEPT_SPLIT,
                        operation=r_op,
                        actor=tester_actor,
                        statuses=r_statuses,
                        detail=f"Role {role!r} refused read on {r_op} yet allowed write on {p_op}",
                    )
                    anomalies.append(
                        RoleAnomaly(
                            kind="ROLE_CONCEPT_SPLIT",
                            operation=p_op,
                            allowed_group=role,
                            refused_group=role,
                            tenant=tenant,
                            witness_operations=(r_op,),
                            anchor=anchor,
                            repeated_refusals=len(r_statuses),
                            tester_actor=tester_actor,
                        )
                    )

    return anomalies
