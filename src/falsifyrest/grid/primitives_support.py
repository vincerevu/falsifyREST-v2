"""Cell measurement record, actor-slot resolution and listing helpers for the cell executor."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.grid.axes import (
    ActorSlot,
    Cell,
    CellOutcome,
)
from falsifyrest.priors.naming import HIGH_PRIVILEGE_ROLE_WORDS, LOW_PRIVILEGE_ROLE_WORDS
from falsifyrest.priors.vocabulary import READONLY_ROLE_WORDS
from falsifyrest.substrate.models import (
    PRIMARY_ID_KEYS,
    Actor,
    Anchor,
    extract_collection_list,
    unwrap_object,
)

PREFERRED_EDIT_TEXT_FIELDS: frozenset[str] = frozenset(
    {"title", "name", "notes", "description", "content", "label", "summary", "comment", "text", "body"}
)


@dataclass(frozen=True)
class CellMeasurement:
    """Measured outcome of running one grid Cell."""

    cell: Cell
    actor: str
    outcome: CellOutcome
    anchor: Anchor | None = None
    statuses: tuple[int, ...] = ()
    detail: str = ""
    evidence_tags: tuple[str, ...] = ()
    query: dict[str, Any] = field(default_factory=dict)
    control_keys: frozenset[str] = frozenset()
    matched_item_keys: frozenset[str] = frozenset()
    matched_item_string_keys: frozenset[str] = frozenset()
    # Anchor-object rule (P1): the concrete objects the cell's requests acted on and the protection status each
    # owner copy stated (``access_signature``). Empty unless the executor records them.
    instances: tuple[str, ...] = ()
    instance_access: dict[str, dict[str, str]] = field(default_factory=dict)


def extract_object_keys(body_json: Any) -> frozenset[str]:
    source = unwrap_object(body_json)
    return frozenset(str(k).lower() for k in source) if source is not None else frozenset()


PAGINATION_PAGE_SIZES: frozenset[int] = frozenset({20, 25, 30, 50, 100, 200, 250, 500, 1000})


def looks_paginated_truncated(obs: Any) -> bool:
    """Return True if a 2xx listing response shows pagination truncation (omission may be on page 2+)."""
    if not obs.is_2xx or not obs.is_json or obs.is_html:
        return False
    body = obs.body_json
    items = extract_collection_list(body)
    if items is None:
        return False
    count = len(items)
    if isinstance(body, dict):
        for key in ("next", "nextPageToken", "next_page_token", "next_cursor", "nextCursor"):
            val = body.get(key)
            if isinstance(val, str) and val.strip():
                return True
        if body.get("has_more") is True or body.get("hasMore") is True or body.get("hasNextPage") is True:
            return True
        for total_key in ("total", "count", "total_count", "totalCount"):
            total_val = body.get(total_key)
            if isinstance(total_val, int) and not isinstance(total_val, bool) and total_val > count:
                return True
    return count in PAGINATION_PAGE_SIZES


def extract_matched_listing_item(observations: tuple[Any, ...], resource_id: str) -> tuple[frozenset[str], frozenset[str]]:
    """Return ``(all_keys, non_empty_string_keys)`` of the listing item matching ``resource_id``."""
    for obs in observations:
        if not obs.is_2xx or not obs.is_json or obs.is_html:
            continue
        items = extract_collection_list(obs.body_json)
        if not items:
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            for pk in PRIMARY_ID_KEYS:
                val = item.get(pk)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip() == resource_id:
                    all_keys = frozenset(str(k).lower() for k in item)
                    str_keys = frozenset(
                        str(k).lower() for k, v in item.items() if isinstance(v, str) and v.strip()
                    )
                    return all_keys, str_keys
    return frozenset(), frozenset()


def role_rank(role: str) -> int:
    low = role.lower()
    if any(w in low for w in HIGH_PRIVILEGE_ROLE_WORDS):
        return 3
    if any(w in low for w in READONLY_ROLE_WORDS):
        return 0
    if any(w in low for w in LOW_PRIVILEGE_ROLE_WORDS):
        return 1
    return 2


def resolve_actor_slots(
    *,
    owner: Actor,
    tester: Actor,
    actors: dict[str, Actor],
) -> dict[ActorSlot, str]:
    """Bind each abstract ``ActorSlot`` to a concrete configured actor name when available."""
    slots: dict[ActorSlot, str] = {
        ActorSlot.TESTER: tester.name,
        ActorSlot.ANONYMOUS: "anonymous",
    }
    tester_rank = role_rank(tester.role)
    lowest_rank: int | None = None
    # No actor declares a tenant: the deployment is the only scope there is, so a lower role in it still tests
    # whether the server draws a role line. A same-rank peer is bound only inside a declared tenant, because its
    # refusal speaks for the tester's standing.
    untenanted = all(a.tenant is None for a in actors.values() if not a.anonymous)
    for name, candidate in actors.items():
        if candidate.anonymous or name in (owner.name, tester.name):
            continue
        same_tenant = owner.tenant is not None and candidate.tenant == owner.tenant
        diff_tenant = owner.tenant is not None and candidate.tenant is not None and candidate.tenant != owner.tenant
        if diff_tenant and ActorSlot.OUTSIDER not in slots:
            slots[ActorSlot.OUTSIDER] = name
        elif same_tenant or untenanted:
            cand_rank = role_rank(candidate.role)
            if cand_rank < tester_rank and (lowest_rank is None or cand_rank < lowest_rank):
                lowest_rank = cand_rank
                slots[ActorSlot.LOWER_ROLE] = name
            elif same_tenant and cand_rank == tester_rank and ActorSlot.PEER not in slots:
                slots[ActorSlot.PEER] = name
    return slots
