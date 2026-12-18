"""Seed selection and small scheduling helpers shared by the scan stages."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import (
    PRINCIPAL_PARAM_STEMS,
    PRINCIPAL_PATH_STEMS,
)
from falsifyrest.substrate.budget import Deadline
from falsifyrest.substrate.models import (
    Resource,
    unwrap_object,
)


def split_tester_rounds(owner: Any, testers: list[Any]) -> tuple[list[Any], list[Any]]:
    """Split testers into a first round (one per privilege rank and tenant relation to the owner) and the rest.

    Testers that share a rank and a tenant relation to the owner tend to produce the same evidence. Measuring one of
    each on every resource first spreads a fixed budget across operations instead of spending it on the first few.
    """
    from falsifyrest.grid.primitives_support import role_rank

    owner_tenant = getattr(owner, "tenant", None)

    def relation(actor: Any) -> str:
        if owner_tenant is not None and actor.tenant is not None:
            return "same" if actor.tenant == owner_tenant else "diff"
        return "none"

    first: list[Any] = []
    rest: list[Any] = []
    seen: set[tuple[int, str]] = set()
    for actor in testers:
        key = (role_rank(actor.role), relation(actor))
        (rest if key in seen else first).append(actor)
        seen.add(key)
    return first, rest


def resource_access_priority(res: Resource, priors: NamePriors | None) -> int:
    """Rank resources for seed selection: RESTRICTED/private (0) < neutral (1) < OPEN/public (2)."""
    if priors is None or not priors.enabled:
        return 1
    body = unwrap_object(res.body)
    if body is None:
        return 1
    for k, v in body.items():
        if not priors.is_access_control_field(k):
            continue
        if isinstance(v, str):
            cls = priors.classify_access_enum_value(v)
            if cls == "RESTRICTED":
                return 0
            if cls == "OPEN":
                return 2
        elif isinstance(v, bool):
            is_priv_key = "private" in k.lower()
            return 0 if (is_priv_key and v) or (not is_priv_key and not v) else 2
    return 1


def deep_access_priority(res: Resource, priors: NamePriors | None) -> int:
    """``resource_access_priority`` reading every access-control field, one nested object deep
    (``{"metadata": {"public": "false"}}``), with ``"true"``/``"false"`` text read as a flag and a share list read
    as shared (empty: private): public anywhere (2) < private (0) < shared with named actors or unknown (1)."""
    if priors is None or not priors.enabled:
        return 1
    body = unwrap_object(res.body)
    if body is None:
        return 1
    fields = list(body.items()) + [
        (k, v) for nested in body.values() if isinstance(nested, dict) for k, v in nested.items()
    ]
    found: set[int] = set()
    for k, v in fields:
        if not priors.is_access_control_field(k):
            continue
        if isinstance(v, str) and v.strip().lower() in ("true", "false"):
            v = v.strip().lower() == "true"
        if isinstance(v, bool):
            is_priv_key = "private" in k.lower()
            found.add(0 if (is_priv_key and v) or (not is_priv_key and not v) else 2)
        elif isinstance(v, str):
            cls = priors.classify_access_enum_value(v)
            if cls is not None:
                found.add(0 if cls == "RESTRICTED" else 2)
        elif isinstance(v, list):
            found.add(1 if v else 0)
    if 2 in found:
        return 2
    return 0 if found == {0} else 1


def _scatter_key(op_path: str) -> str:
    """Stable pseudo-random order of operations: a budget cut then drops a scattered subset, not an alphabet tail."""
    return hashlib.sha1(op_path.encode("utf-8")).hexdigest()


def select_balanced_resources(
    pool: SeedPool,
    *,
    max_per_operation: int,
    priors: NamePriors | None = None,
    scatter: bool = False,
    deep: bool = False,
) -> list[Resource]:
    """Select up to ``max_per_operation`` seeds per operation (preferring restricted & diverse owners) and interleave.

    Operations are ordered alphabetically, or by a stable hash when ``scatter`` is set. With ``deep`` (deep grounding)
    the owner's non-public objects are recognised also through nested flags and share lists (``deep_access_priority``)."""
    rank = deep_access_priority if deep else resource_access_priority
    cap = max(1, max_per_operation)
    by_op: dict[str, list[Resource]] = defaultdict(list)
    for res in pool.all_resources():
        by_op[res.operation_path].append(res)

    selected_by_op: list[list[Resource]] = []
    for op_path in sorted(by_op, key=_scatter_key if scatter else None):
        group = sorted(by_op[op_path], key=lambda r: rank(r, priors))
        chosen: list[Resource] = []
        seen_owners: set[str] = set()
        for res in group:
            if len(chosen) >= cap:
                break
            if res.owner not in seen_owners:
                seen_owners.add(res.owner)
                chosen.append(res)
        if len(chosen) < cap:
            chosen_ids = {r.resource_id for r in chosen}
            for res in group:
                if len(chosen) >= cap:
                    break
                if res.resource_id not in chosen_ids:
                    chosen_ids.add(res.resource_id)
                    chosen.append(res)
        selected_by_op.append(chosen)

    interleaved: list[Resource] = []
    max_len = max((len(g) for g in selected_by_op), default=0)
    for idx in range(max_len):
        for group in selected_by_op:
            if idx < len(group):
                interleaved.append(group[idx])
    return interleaved


def resolve_assoc_child_ids(
    rel_seg: str,
    param_name: str,
    *,
    pool: SeedPool,
    identity: IdentityBinder,
    actors: dict[str, Any],
    owner: str,
    limit: int = 2,
) -> list[str]:
    """Return up to ``limit`` candidate child IDs for a 2-param association route."""
    out: list[str] = []
    for rid in pool.ids_for_stem(param_name) or pool.ids_for_stem(rel_seg):
        if rid not in out:
            out.append(rid)
            if len(out) >= limit:
                return out
    if normalize_stem(param_name) in PRINCIPAL_PARAM_STEMS or normalize_stem(rel_seg) in PRINCIPAL_PATH_STEMS:
        for name, act in actors.items():
            if act.anonymous or name == owner:
                continue
            ident = identity.verify(name)
            if ident is not None and ident.principal and ident.principal not in out:
                out.append(ident.principal)
                if len(out) >= limit:
                    break
    return out


def is_soft_capped(deadline: Deadline, *, fraction: float) -> bool:
    if deadline.timeout_seconds is None or deadline.timeout_seconds <= 0:
        return False
    return deadline.elapsed_seconds() >= deadline.timeout_seconds * fraction


def is_tester_own_identity_record(resource: Resource, tester_ident: Any) -> bool:
    """Return True iff ``resource`` is demonstrably ``tester``'s own user/account record."""
    if tester_ident is None or resource.resource_id != tester_ident.principal:
        return False
    if not isinstance(resource.body, dict):
        return False
    secondary_unique = {v for v in getattr(tester_ident, "unique_values", ()) if v and v != tester_ident.principal}
    if not secondary_unique:
        return False
    body = unwrap_object(resource.body) or {}
    body_vals = {
        str(v).strip()
        for v in body.values()
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()
    }
    return bool(body_vals & secondary_unique)
