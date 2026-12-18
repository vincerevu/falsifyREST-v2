"""Pick the parent seed whose sub-read (``GET <item>/<word>``) is not empty for its owner.

An owner's first parent may have no children while another of the owner's parents does: an empty owner
control leaves the case without evidence, so a few other parents of the same owner are tried first."""
from __future__ import annotations

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Probe, Resource, extract_collection_list

MAX_PARENT_TRIES = 4


def sub_path(parent: Resource, sub_tail: str, trailing_slash: bool) -> str:
    base = f"{parent.item_path.rstrip('/')}/{sub_tail}"
    return base + "/" if trailing_slash else base


def _is_empty(body: object) -> bool:
    items = extract_collection_list(body)
    if items is not None:
        return not items
    return body in (None, {}, "", [])


def _nonempty_key(sub_key: str, owner: str) -> tuple[str, str]:
    return (sub_key, "\x00nonempty:" + owner)


def owner_control_nonempty(chosen: dict[tuple[str, str], Resource], sub_key: str, owner: str) -> bool:
    """True once some tried parent's sub-read returned content to ``owner`` (recorded by pick_nonempty_parent)."""
    return _nonempty_key(sub_key, owner) in chosen


def pick_nonempty_parent(
    *,
    client: HTTPClient,
    pool: SeedPool | None,
    queries: QueryCarrier,
    resource: Resource,
    sub_key: str,
    sub_tail: str,
    trailing_slash: bool,
    chosen: dict[tuple[str, str], Resource],
) -> Resource:
    """``resource`` or another seed of the same route and owner whose sub-read returns something to the owner."""
    memo_key = (sub_key, resource.owner)
    if memo_key in chosen:
        return chosen[memo_key]
    peers = [resource]
    if pool is not None:
        peers += [r for r in pool.for_operation(resource.operation_path) if r.owner == resource.owner and r != resource]
    picked = resource
    query = queries.queries_for(f"GET {resource.operation_path}", resource.owner)
    for idx, parent in enumerate(peers[:MAX_PARENT_TRIES]):
        if not client.budget.can_afford(1):
            break
        try:
            obs = client.send(
                Probe(f"subget_parent:{sub_key}:{resource.owner}:{idx}", resource.owner, "GET",
                      sub_path(parent, sub_tail, trailing_slash), query=query, tag="acquisition")
            )
        except ProtectedOperationError:
            break
        if obs.is_2xx and obs.is_json and not _is_empty(obs.body_json):
            picked = parent
            chosen[_nonempty_key(sub_key, resource.owner)] = parent
            break
    chosen[memo_key] = picked
    return picked
