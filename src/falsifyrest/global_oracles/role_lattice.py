"""Passive Role x Operation formal-concept lattice for function-level (BFLA) anomalies.

Strictly passive: operates only over already-recorded ``Observation`` objects (zero HTTP I/O).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from falsifyrest.priors.vocabulary import META_ONLY_KEYS, NON_RECORD_SUBPATHS, SELF_OR_AUTH_PATH_RE
from falsifyrest.substrate.models import (
    COLLECTION_ENVELOPE_KEYS,
    PRIMARY_ID_KEYS,
    Actor,
    Anchor,
    Observation,
    ScopeEvidenceSource,
    extract_collection_list,
    is_soft_auth_refusal_obs,
    is_soft_error_body,
)

_SECRET_VALUE_RE = re.compile(
    r"^(eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}|(sk|pk|tok|key|secret)_[A-Za-z0-9_-]{8,})$"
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


@dataclass
class _TenantRoleMatrix:
    tenant: str
    roles: list[str]
    ops: list[str]
    cell: dict[tuple[str, str], str]
    ops_by_family: dict[str, list[str]]
    role_allows: dict[tuple[str, str], list[Observation]]
    role_refusals: dict[tuple[str, str], list[int]]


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
        return "/" + "/".join(static[:-1])
    return "/" + "/".join(static) if static else "/"


def _is_self_or_auth(operation_key: str) -> bool:
    path = operation_key.split(" ", 1)[1] if " " in operation_key else operation_key
    return bool(SELF_OR_AUTH_PATH_RE.search(path))


def _is_allow(obs: Observation) -> bool:
    if not obs.is_2xx or obs.is_html:
        return False
    if obs.probe.method.upper() == "GET" and obs.status_code == 204:
        return False
    return not is_soft_error_body(obs.body_json)


def _has_non_empty_records(obs: Observation) -> bool:
    """Return True iff ``obs`` is a non-error JSON 2xx response containing actual non-empty record data."""
    if not _is_allow(obs) or not obs.is_json:
        return False
    body = obs.body_json
    if isinstance(body, list):
        return len(body) > 0
    if isinstance(body, dict):
        if is_soft_error_body(body):
            return False
        for key in COLLECTION_ENVELOPE_KEYS:
            if key in body:
                val = body[key]
                if isinstance(val, (list, dict)):
                    return len(val) > 0
        list_vals = [v for v in body.values() if isinstance(v, list)]
        if list_vals:
            return any(len(v) > 0 for v in list_vals)
        non_meta = {k: v for k, v in body.items() if k.lower() not in META_ONLY_KEYS and v not in (None, "", [], {})}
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


def _build_tenant_matrices(
    observations: list[Observation],
    actors: dict[str, Actor],
    server_roles: dict[str, str],
) -> list[_TenantRoleMatrix]:
    """Group live observations into per-tenant Role x Operation ALLOW/REFUSE matrices."""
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
        role = server_roles.get(actor_name) or a.role
        return (tenant, role.lower())

    by_tenant_target: dict[tuple[str, str, str], dict[str, list[tuple[str, str, Observation]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for obs in valid_obs:
        grp = group_of(obs.probe.actor)
        if grp is None:
            continue
        tenant, role = grp
        if obs.is_refusal or is_soft_auth_refusal_obs(obs):
            kind = "REFUSE"
        elif _is_allow(obs):
            kind = "ALLOW"
        else:
            continue
        concrete = obs.probe.path.split("?", 1)[0]
        by_tenant_target[(tenant, obs.operation_key or "", concrete)][role].append((obs.probe.actor, kind, obs))

    role_refusals_all: dict[str, dict[tuple[str, str], list[int]]] = defaultdict(lambda: defaultdict(list))
    role_allows_all: dict[str, dict[tuple[str, str], list[Observation]]] = defaultdict(lambda: defaultdict(list))
    op_passing_actors: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))

    for (tenant, op_key, _concrete), role_map in by_tenant_target.items():
        for role, entries in role_map.items():
            for act, k, obs in entries:
                if k == "ALLOW":
                    role_allows_all[tenant][(role, op_key)].append(obs)
                    op_passing_actors[(tenant, op_key)][role].add(act)

    for (tenant, op_key, _concrete), role_map in by_tenant_target.items():
        has_path_param = "{" in op_key
        is_mutating = op_key.split(" ", 1)[0] in ("POST", "PUT", "PATCH", "DELETE")
        for role, entries in role_map.items():
            allow_obs = [o for _, k, o in entries if k == "ALLOW"]
            refuse_obs = [o for _, k, o in entries if k == "REFUSE"]
            if refuse_obs and not allow_obs:
                other_passing_actors = {
                    act
                    for other_role, other_entries in role_map.items()
                    if other_role != role
                    for act, k, _ in other_entries
                    if k == "ALLOW"
                }
                min_other = 2 if has_path_param else 1
                passing_ok = len(other_passing_actors) >= min_other
                if not passing_ok and has_path_param and is_mutating and not role_allows_all[tenant].get((role, op_key)):
                    # Mutation trials run on independent disposable fixture IDs, so check operation-level
                    # same-tenant controls for explicit HTTP 403 refusals when this role never succeeded.
                    op_other_actors = {
                        act
                        for other_role, acts in op_passing_actors[(tenant, op_key)].items()
                        if other_role != role
                        for act in acts
                    }
                    if len(op_other_actors) >= 1 and all(o.status_code == 403 for o in refuse_obs):
                        passing_ok = True
                if passing_ok:
                    for o in refuse_obs:
                        if o.status_code is not None:
                            role_refusals_all[tenant][(role, op_key)].append(o.status_code)

    matrices: list[_TenantRoleMatrix] = []
    tenants = sorted(set(role_allows_all.keys()) | set(role_refusals_all.keys()))
    for tenant in tenants:
        allows = role_allows_all[tenant]
        refusals = role_refusals_all[tenant]
        pairs = list(allows.keys()) + list(refusals.keys())
        roles = sorted({r for r, _ in pairs})
        ops = sorted({op for _, op in pairs})
        if len(roles) < 2:
            continue

        cell: dict[tuple[str, str], str] = {}
        for r in roles:
            for op in ops:
                has_a = bool(allows.get((r, op)))
                has_r = bool(refusals.get((r, op)))
                if has_a and not has_r:
                    cell[(r, op)] = "ALLOW"
                elif has_r and not has_a:
                    cell[(r, op)] = "REFUSE"
                elif has_a and has_r:
                    cell[(r, op)] = "MIXED"

        ops_by_family: dict[str, list[str]] = defaultdict(list)
        for op in ops:
            ops_by_family[_operation_family(op)].append(op)

        matrices.append(
            _TenantRoleMatrix(
                tenant=tenant,
                roles=roles,
                ops=ops,
                cell=cell,
                ops_by_family=ops_by_family,
                role_allows=allows,
                role_refusals=refusals,
            )
        )
    return matrices


def _detect_lattice_inversions(m: _TenantRoleMatrix, *, min_order_witnesses: int) -> list[RoleAnomaly]:
    """Detect leave-one-out ROLE_LATTICE_INVERSION anomalies within each operation family."""
    anomalies: list[RoleAnomaly] = []
    for fam_ops in m.ops_by_family.values():
        if len(fam_ops) < 2:
            continue
        for target_op in fam_ops:
            other_ops = [w for w in fam_ops if w != target_op]
            for high in m.roles:
                for low in m.roles:
                    if high == low:
                        continue
                    if m.cell.get((low, target_op)) != "ALLOW" or m.cell.get((high, target_op)) != "REFUSE":
                        continue
                    witnesses = [
                        w for w in other_ops if m.cell.get((high, w)) == "ALLOW" and m.cell.get((low, w)) == "REFUSE"
                    ]
                    # Check comparability across the ENTIRE tenant matrix so incomparable peer roles
                    # (e.g. different functional domains) are never mistaken for a strict hierarchy.
                    global_counter = [
                        w
                        for w in m.ops
                        if w != target_op and m.cell.get((low, w)) == "ALLOW" and m.cell.get((high, w)) == "REFUSE"
                    ]
                    if len(witnesses) < min_order_witnesses or global_counter:
                        continue
                    statuses = tuple(m.role_refusals.get((high, target_op), ()))
                    if not statuses:
                        continue
                    tester_actor = m.role_allows[(low, target_op)][0].probe.actor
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
                            tenant=m.tenant,
                            witness_operations=tuple(witnesses),
                            anchor=anchor,
                            repeated_refusals=len(statuses),
                            tester_actor=tester_actor,
                        )
                    )
    return anomalies


def _detect_channel_denials(
    m: _TenantRoleMatrix,
    *,
    min_refusals: int,
) -> tuple[list[RoleAnomaly], set[tuple[str, str]]]:
    """Detect same-family ROLE_CHANNEL_DENIAL secret leaks across GET routes."""
    anomalies: list[RoleAnomaly] = []
    emitted: set[tuple[str, str]] = set()
    for fam_ops in m.ops_by_family.values():
        get_ops = [op for op in fam_ops if op.startswith("GET ")]
        if len(get_ops) < 2:
            continue
        for role in m.roles:
            refused_gets = [op for op in get_ops if m.cell.get((role, op)) == "REFUSE"]
            allowed_gets = [op for op in get_ops if m.cell.get((role, op)) == "ALLOW"]
            for r_op in refused_gets:
                r_statuses = tuple(m.role_refusals.get((role, r_op), ()))
                if len(r_statuses) < min_refusals:
                    continue
                protected_secrets: set[str] = set()
                for other_role in m.roles:
                    if other_role != role:
                        for o in m.role_allows.get((other_role, r_op), ()):
                            protected_secrets |= _secret_strings(o.body_json)
                if not protected_secrets:
                    continue
                for a_op in allowed_gets:
                    a_obs = m.role_allows.get((role, a_op), [])
                    leaked = [
                        s
                        for s in protected_secrets
                        if any(s in json.dumps(o.body_json, ensure_ascii=False) for o in a_obs if o.is_json)
                    ]
                    if not leaked:
                        continue
                    tester_actor = a_obs[0].probe.actor
                    emitted.add((role, a_op))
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
                            tenant=m.tenant,
                            witness_operations=(r_op,),
                            anchor=anchor,
                            repeated_refusals=len(r_statuses),
                            tester_actor=tester_actor,
                        )
                    )
    return anomalies, emitted


def _extract_response_item_ids(obs: Observation) -> set[str]:
    """Return primary item IDs from a JSON collection/object response, or empty set if none."""
    if not _is_allow(obs) or not obs.is_json:
        return set()
    items = extract_collection_list(obs.body_json)
    ids: set[str] = set()
    if items is not None:
        for item in items:
            if isinstance(item, dict):
                for pk in PRIMARY_ID_KEYS:
                    val = item.get(pk)
                    if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                        ids.add(str(val).strip())
                        break
        return ids
    if isinstance(obs.body_json, dict):
        for pk in PRIMARY_ID_KEYS:
            val = obs.body_json.get(pk)
            if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                ids.add(str(val).strip())
                break
    return ids


# Verb prefixes of RPC-style sub-routes (``get-preferences``, ``update_settings``): the noun after them names
# what the route serves.
_RPC_VERB_PREFIXES: frozenset[str] = frozenset({"get", "set", "update", "save", "fetch", "list", "my"})


def is_non_record_subpath(subpath: str) -> bool:
    """True when a static sub-route serves caller or service data (``preferences``, ``get-preferences``)."""
    low = subpath.lower()
    if low in NON_RECORD_SUBPATHS:
        return True
    tokens = [t for t in re.split(r"[-_.]", low) if t]
    return len(tokens) >= 2 and tokens[0] in _RPC_VERB_PREFIXES and "_".join(tokens[1:]) in NON_RECORD_SUBPATHS


def _looks_self_scoped_static_child(
    m: _TenantRoleMatrix,
    *,
    role: str,
    r_op: str,
    a_op: str,
    a_obs: list[Observation],
) -> bool:
    """Return True if a zero-param static child GET looks caller-scoped rather than a shared collection leak."""
    # Non-list object without any primary record ID (e.g. caller capability/settings map) is not leaked records.
    if not any(
        extract_collection_list(o.body_json) is not None or bool(_extract_response_item_ids(o))
        for o in a_obs
        if _is_allow(o) and o.is_json
    ):
        return True

    # Compare returned item IDs across actors/roles: if a role allowed the parent r_op also called a_op
    # and observed completely disjoint (or empty) records compared to `role`, a_op is caller-scoped ("my ...").
    tester_ids: set[str] = set()
    by_actor: dict[str, set[str]] = defaultdict(set)
    for o in a_obs:
        ids = _extract_response_item_ids(o)
        tester_ids |= ids
        if ids:
            by_actor[o.probe.actor] |= ids
    if not tester_ids:
        return False

    parent_allowed_roles = [other for other in m.roles if other != role and m.cell.get((other, r_op)) == "ALLOW"]
    for higher in parent_allowed_roles:
        h_obs = m.role_allows.get((higher, a_op), [])
        if not h_obs:
            continue
        higher_ids: set[str] = set()
        for o in h_obs:
            higher_ids |= _extract_response_item_ids(o)
        if not (tester_ids & higher_ids):
            return True

    # Also check distinct non-admin actors sharing `role`: if >=2 actors returned non-empty IDs with zero overlap,
    # the static sub-route is partitioned per-caller (self-scoped).
    actor_sets = [s for s in by_actor.values() if s]
    return len(actor_sets) >= 2 and all(not (actor_sets[0] & s) for s in actor_sets[1:])


def _detect_concept_splits(
    m: _TenantRoleMatrix,
    *,
    min_refusals: int,
    already_emitted: set[tuple[str, str]],
) -> list[RoleAnomaly]:
    """Detect same-concept ROLE_CONCEPT_SPLIT (parent GET refused, child GET or POST allowed)."""
    anomalies: list[RoleAnomaly] = []
    zero_param_gets = [op for op in m.ops if op.startswith("GET ") and "{" not in op]
    child_gets = [op for op in m.ops if op.startswith("GET ")]
    zero_param_posts = [op for op in m.ops if op.startswith("POST ") and "{" not in op]
    emitted: set[tuple[str, str]] = set(already_emitted)

    for role in m.roles:
        for r_op in zero_param_gets:
            if m.cell.get((role, r_op)) != "REFUSE":
                continue
            r_statuses = tuple(m.role_refusals.get((role, r_op), ()))
            if len(r_statuses) < min_refusals:
                continue
            base_path = r_op[4:].rstrip("/")
            if not base_path:
                continue

            has_item_allow = any(
                op.startswith(f"GET {base_path}/")
                and "{" in op[len(f"GET {base_path}/") :]
                and "/" not in op[len(f"GET {base_path}/") :].strip("/")
                and m.cell.get((role, op)) == "ALLOW"
                for op in m.ops
            )
            if not has_item_allow:
                for a_op in child_gets:
                    if a_op == r_op or (role, a_op) in emitted or m.cell.get((role, a_op)) != "ALLOW":
                        continue
                    a_path = a_op[4:].rstrip("/")
                    if not a_path.startswith(base_path + "/"):
                        continue
                    tail_parts = [p for p in a_path[len(base_path) + 1 :].split("/") if p]
                    if len(tail_parts) == 1 and not tail_parts[0].startswith("{"):
                        subpath = tail_parts[0]
                    elif len(tail_parts) == 2 and tail_parts[0].startswith("{") and not tail_parts[1].startswith("{"):
                        subpath = tail_parts[1]
                    else:
                        continue
                    if is_non_record_subpath(subpath):
                        continue
                    a_obs = m.role_allows.get((role, a_op), [])
                    if not any(_has_non_empty_records(o) for o in a_obs):
                        continue
                    if len(tail_parts) == 1 and _looks_self_scoped_static_child(
                        m, role=role, r_op=r_op, a_op=a_op, a_obs=a_obs
                    ):
                        continue
                    tester_actor = a_obs[0].probe.actor
                    emitted.add((role, a_op))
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
                            tenant=m.tenant,
                            witness_operations=(r_op,),
                            anchor=anchor,
                            repeated_refusals=len(r_statuses),
                            tester_actor=tester_actor,
                        )
                    )

            for p_op in zero_param_posts:
                if (role, p_op) in emitted or m.cell.get((role, p_op)) != "ALLOW":
                    continue
                p_path = p_op[5:].rstrip("/")
                if p_path != base_path:
                    if not p_path.startswith(base_path + "/"):
                        continue
                    p_sub = p_path[len(base_path) + 1 :]
                    if "/" in p_sub or is_non_record_subpath(p_sub):
                        continue
                p_obs = m.role_allows.get((role, p_op), [])
                if not p_obs or not any(_has_non_empty_records(o) or o.status_code == 201 for o in p_obs):
                    continue
                tester_actor = p_obs[0].probe.actor
                emitted.add((role, p_op))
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
                        tenant=m.tenant,
                        witness_operations=(r_op,),
                        anchor=anchor,
                        repeated_refusals=len(r_statuses),
                        tester_actor=tester_actor,
                    )
                )
    return anomalies


def _detect_mutation_concept_splits(
    m: _TenantRoleMatrix,
    *,
    min_refusals: int,
    already_emitted: set[tuple[str, str]],
) -> list[RoleAnomaly]:
    """Detect CRUD write-consistency splits where an empirically non-mutating role can write on one family."""
    anomalies: list[RoleAnomaly] = []
    emitted: set[tuple[str, str]] = set(already_emitted)
    write_methods = ("PATCH", "PUT", "POST")

    for role in m.roles:
        # An empirically non-mutating role is refused DELETE on at least 2 families and allowed on at most 1
        # (tolerating a single buggy DELETE endpoint in the target while excluding editors/admins).
        refused_delete_fams: set[str] = set()
        allowed_delete_fams: set[str] = set()
        for op in m.ops:
            if not op.startswith("DELETE "):
                continue
            d_fam = _operation_family(op)
            d_state = m.cell.get((role, op))
            if d_state == "REFUSE" and len(m.role_refusals.get((role, op), ())) >= min_refusals:
                refused_delete_fams.add(d_fam)
            elif d_state == "ALLOW":
                allowed_delete_fams.add(d_fam)
        if len(allowed_delete_fams) > 1 or len(refused_delete_fams) <= len(allowed_delete_fams):
            continue

        refused_write_fams: set[str] = set()
        allowed_write_fams: set[str] = set()
        for op in m.ops:
            method = op.split(" ", 1)[0]
            if method not in write_methods:
                continue
            w_fam = op[5:].rstrip("/") if (method == "POST" and "{" not in op) else _operation_family(op)
            state = m.cell.get((role, op))
            if state == "REFUSE" and len(m.role_refusals.get((role, op), ())) >= min_refusals:
                refused_write_fams.add(w_fam)
            elif state == "ALLOW":
                allowed_write_fams.add(w_fam)

        for fam, fam_ops in m.ops_by_family.items():
            # Require a repeated DELETE refusal on this exact family as the direct same-concept anchor.
            del_anchor_op: str | None = None
            del_statuses: tuple[int, ...] = ()
            for op in fam_ops:
                if op.startswith("DELETE ") and m.cell.get((role, op)) == "REFUSE":
                    st = tuple(m.role_refusals.get((role, op), ()))
                    if len(st) >= min_refusals:
                        del_anchor_op = op
                        del_statuses = st
                        break
            if del_anchor_op is None:
                continue

            other_refused_writes = refused_write_fams - {fam}
            other_allowed_writes = allowed_write_fams - {fam}
            if len(other_refused_writes) < 2 or other_allowed_writes:
                continue

            candidate_writes = [op for op in fam_ops if op.split(" ", 1)[0] in write_methods]
            for p_op in m.ops:
                if p_op.startswith("POST ") and p_op[5:].rstrip("/") == fam and p_op not in candidate_writes:
                    candidate_writes.append(p_op)

            for w_op in candidate_writes:
                if (role, w_op) in emitted or m.cell.get((role, w_op)) != "ALLOW":
                    continue
                w_obs = m.role_allows.get((role, w_op), [])
                if not w_obs or not any(_has_non_empty_records(o) or o.status_code == 201 for o in w_obs):
                    continue
                tester_actor = w_obs[0].probe.actor
                emitted.add((role, w_op))
                anchor = Anchor(
                    kind="ROLE_REFUSAL",
                    source=ScopeEvidenceSource.ROLE_CONCEPT_SPLIT,
                    operation=del_anchor_op,
                    actor=tester_actor,
                    statuses=del_statuses,
                    detail=(
                        f"Role {role!r} refused {del_anchor_op} and writes across {len(other_refused_writes)} "
                        f"other families yet allowed {w_op}"
                    ),
                )
                anomalies.append(
                    RoleAnomaly(
                        kind="ROLE_CONCEPT_SPLIT",
                        operation=w_op,
                        allowed_group=role,
                        refused_group=role,
                        tenant=m.tenant,
                        witness_operations=(del_anchor_op,),
                        anchor=anchor,
                        repeated_refusals=len(del_statuses),
                        tester_actor=tester_actor,
                    )
                )
    return anomalies


def analyze_role_lattice(
    *,
    observations: list[Observation],
    actors: dict[str, Actor],
    server_roles: dict[str, str] | None = None,
    min_refusals: int = 2,
    min_order_witnesses: int = 2,
) -> list[RoleAnomaly]:
    """Derive per-tenant Role x Operation matrices and detect BFLA inversions, channel leaks, and concept splits."""
    anomalies: list[RoleAnomaly] = []
    for matrix in _build_tenant_matrices(observations, actors, server_roles or {}):
        anomalies.extend(_detect_lattice_inversions(matrix, min_order_witnesses=min_order_witnesses))
        channel_leaks, emitted = _detect_channel_denials(matrix, min_refusals=min_refusals)
        anomalies.extend(channel_leaks)
        concept_splits = _detect_concept_splits(matrix, min_refusals=min_refusals, already_emitted=emitted)
        anomalies.extend(concept_splits)
        emitted |= {(a.allowed_group, a.operation) for a in concept_splits}
        anomalies.extend(_detect_mutation_concept_splits(matrix, min_refusals=min_refusals, already_emitted=emitted))
    return anomalies
