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


def _alternate_ids(body: Any) -> list[tuple[str, str]]:
    if not isinstance(body, dict):
        return []
    return [
        (k, str(v).strip())
        for k, v in body.items()
        if k.lower() in ALTERNATE_ID_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()
    ]


def repair_alternate_identifiers(
    *, client: HTTPClient, pool: SeedPool, queries: QueryCarrier, next_probe_id: Any
) -> int:
    """For each item route, when its owner cannot read a seed by id (404) but can by another identifier
    field of the same object, re-address every seed of that route by that field. One trial seed per route.
    Returns the number of seeds re-addressed."""
    by_op: dict[str, list[Resource]] = defaultdict(list)
    for res in pool.all_resources():
        if res.operation_path.rstrip("/").endswith("}") and _alternate_ids(res.body):
            by_op[res.operation_path].append(res)
    repaired = 0
    for op_path, seeds in by_op.items():
        trial = seeds[0]
        key = _working_key(client, trial, queries.queries_for(f"GET {op_path}", trial.owner), next_probe_id)
        if key is None:
            continue
        for res in seeds:
            value = str(res.body.get(key, "")).strip()
            if value:
                pool.replace(res, replace(res, resource_id=value, item_path=_swap_last_segment(res.item_path, value)))
                repaired += 1
    return repaired


def _working_key(client: HTTPClient, trial: Resource, query: dict[str, Any], next_probe_id: Any) -> str | None:
    if not client.budget.can_afford(1 + len(_alternate_ids(trial.body))):
        return None
    try:
        first = client.send(Probe(next_probe_id("idcheck"), trial.owner, "GET", trial.item_path, query=query, tag="acquisition"))
        if first.status_code != 404:
            return None
        for key, value in _alternate_ids(trial.body):
            path = _swap_last_segment(trial.item_path, value)
            obs = client.send(Probe(next_probe_id("idalt"), trial.owner, "GET", path, query=query, tag="acquisition"))
            if obs.is_2xx and obs.is_json and not obs.is_html:
                return key
    except ProtectedOperationError:
        return None
    return None
