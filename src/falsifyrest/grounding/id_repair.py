"""Seeds whose route takes another identifier than ``id`` (a share hash, a slug)."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.vocabulary import ALTERNATE_ID_KEYS
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Probe, Resource


def _swap_last_segment(item_path: str, value: str) -> str:
    head, _, _ = item_path.rstrip("/").rpartition("/")
    return f"{head}/{value}"


# Identifier-like fields tried, in order, when the id a route was bound with is rejected (``deep`` mode).
_BINDING_KEY_ORDER = ("uuid", "slug", "name", "id", "key", "handle", "code", "identifier", "hash", "username", "login")
# Statuses of a read that say "this value does not address a record" (not a refusal of access).
_UNBOUND_STATUSES = (400, 404, 410, 422)
MAX_TRIALS = 60


def _alternate_ids(body: Any, *, current: str = "", broad: bool = False) -> list[tuple[str, str]]:
    if not isinstance(body, dict):
        return []
    scalars = [
        (k, str(v).strip())
        for k, v in body.items()
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip() and "/" not in str(v)
    ]
    if not broad:
        return [(k, v) for k, v in scalars if k.lower() in ALTERNATE_ID_KEYS]
    wanted = [
        (k, v)
        for k, v in scalars
        if v != current and len(v) <= 120 and (k.lower() in _BINDING_KEY_ORDER or k.lower().endswith(("_id", "_uuid", "_name", "_slug")))
    ]

    def rank(kv: tuple[str, str]) -> int:
        low = kv[0].lower()
        return _BINDING_KEY_ORDER.index(low) if low in _BINDING_KEY_ORDER else len(_BINDING_KEY_ORDER)

    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for k, v in sorted(wanted, key=rank):
        if v not in seen:
            seen.add(v)
            out.append((k, v))
    return out[:5]


def repair_alternate_identifiers(
    *, client: HTTPClient, pool: SeedPool, queries: QueryCarrier, next_probe_id: Any, deep: bool = False
) -> int:
    """For each item route, when its owner cannot read a seed by id (404) but can by another identifier
    field of the same object, re-address every seed of that route by that field. One trial seed per route.

    ``deep`` widens the trial: every item route is tried, 400/422/410 count as "not addressed", every identifier-like
    field (``name``, ``slug``, ``uuid``, ``<entity>_id`` ...) is a candidate, and when the recorded owner's own read
    did not address the record (400/404/410/422), no field works, and another actor reads the same address, the
    seed is re-owned by that actor. A seed its recorded owner reads is never re-owned: another actor's successful
    read of it is visibility (the very thing the grids test), not ownership. The field that worked is remembered
    per route in ``pool.binding_fields``. Returns the number of seeds re-addressed or re-owned."""
    by_op: dict[str, list[Resource]] = defaultdict(list)
    for res in pool.all_resources():
        if not res.operation_path.rstrip("/").endswith("}"):
            continue
        if _alternate_ids(res.body, current=res.resource_id, broad=deep):
            by_op[res.operation_path].append(res)
    repaired = 0
    for trials, (op_path, seeds) in enumerate(by_op.items()):
        if deep and trials >= MAX_TRIALS:
            break
        trial = seeds[0]
        query = queries.queries_for(f"GET {op_path}", trial.owner)
        unbound, key = _working_key(client, trial, query, next_probe_id, deep=deep)
        if key is None:
            if deep and unbound:
                repaired += _reassign_owner(client, pool, seeds, query, next_probe_id)
            continue
        pool.binding_fields[op_path] = key
        for res in seeds:
            value = str(res.body.get(key, "")).strip()
            if value:
                pool.replace(res, replace(res, resource_id=value, item_path=_swap_last_segment(res.item_path, value)))
                repaired += 1
    return repaired


def _reassign_owner(client: HTTPClient, pool: SeedPool, seeds: list[Resource], query: dict[str, Any], next_probe_id: Any) -> int:
    """The trial seed reads 4xx for its recorded owner but 2xx for another actor: that actor owns the route's seeds."""
    trial = seeds[0]
    others = [a.name for a in client.actors.values() if not a.anonymous and a.name != trial.owner][:2]
    for name in others:
        if not client.budget.can_afford(1):
            return 0
        try:
            obs = client.send(Probe(next_probe_id("idowner"), name, "GET", trial.item_path, query=query, tag="acquisition"))
        except ProtectedOperationError:
            return 0
        if obs.is_2xx and obs.is_json and not obs.is_html:
            pool.replace(trial, replace(trial, owner=name))
            return 1
    return 0


def _working_key(
    client: HTTPClient, trial: Resource, query: dict[str, Any], next_probe_id: Any, *, deep: bool = False
) -> tuple[bool, str | None]:
    """``(unbound, key)``: ``unbound`` is True only when the owner's own read of the trial seed answered a
    not-addressed status; ``key`` is the identifier field that then read back, if any."""
    alternates = _alternate_ids(trial.body, current=trial.resource_id, broad=deep)
    if not client.budget.can_afford(1 + len(alternates)):
        return False, None
    bad = _UNBOUND_STATUSES if deep else (404,)
    try:
        first = client.send(Probe(next_probe_id("idcheck"), trial.owner, "GET", trial.item_path, query=query, tag="acquisition"))
        if first.status_code not in bad:
            return False, None
        for key, value in alternates:
            path = _swap_last_segment(trial.item_path, value)
            obs = client.send(Probe(next_probe_id("idalt"), trial.owner, "GET", path, query=query, tag="acquisition"))
            if obs.is_2xx and obs.is_json and not obs.is_html:
                return True, key
    except ProtectedOperationError:
        return False, None
    return True, None
