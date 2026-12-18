"""Parent links for seeds whose own collection has no listing route, read from their foreign-key fields."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace

from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.vocabulary import OWNER_FIELD_KEYS, PRINCIPAL_PARAM_STEMS
from falsifyrest.substrate.models import Resource
from falsifyrest.substrate.openapi import OpenAPISpec


def _is_fk_key(key: str) -> bool:
    low = key.lower()
    return low.endswith(("_id", "_uuid")) or (len(key) > 2 and key.endswith(("Id", "Uuid")))


def _stem_of(resource: Resource) -> str:
    return normalize_stem(resource.collection_path or resource.operation_path)


def link_foreign_key_parents(pool: SeedPool, openapi: OpenAPISpec) -> int:
    """Give a parent to each seed that has no listing route of its own and exactly one resolvable FK parent.

    A seed of ``/v1/template_versions/{id}`` whose body says ``templateId: 79`` becomes a child of the
    seeded ``/v1/templates/79`` when that is the only foreign key that names a seeded object. Its listing
    channel then walks up to the parent's collection, as embedded children already do. Owner and user keys
    never make a parent. Returns the number of links made.
    """
    index: dict[tuple[str, str], list[Resource]] = defaultdict(list)
    for res in pool.all_resources():
        stem = _stem_of(res)
        if stem:
            index[(stem, res.resource_id)].append(res)

    linked = 0
    for res in pool.all_resources():
        if res.parent_id or not isinstance(res.body, dict):
            continue
        if res.collection_path and openapi.get("GET", res.collection_path) is not None:
            continue
        own_stem = _stem_of(res)
        parents: list[Resource] = []
        for key, val in res.body.items():
            if isinstance(val, bool) or not isinstance(val, (str, int)) or not _is_fk_key(key):
                continue
            stem = normalize_stem(key)
            if not stem or stem == own_stem or key.lower() in OWNER_FIELD_KEYS or stem in PRINCIPAL_PARAM_STEMS:
                continue
            matches = [m for m in index.get((stem, str(val)), []) if m is not res]
            if len(matches) == 1:
                parents.append(matches[0])
        if len(parents) != 1:
            continue
        parent = parents[0]
        pool.replace(res, replace(res, parent_id=parent.resource_id, parent_path=parent.item_path))
        linked += 1
    return linked


def link_path_parents(pool: SeedPool, openapi: OpenAPISpec) -> int:
    """Give a parent to each nested seed whose own item path already names it.

    ``/tasks/2/comments/1`` of ``/tasks/{taskID}/comments/{commentID}`` is a child of ``/tasks/2`` whenever
    the spec has ``GET /tasks/{id}``-shaped route for that prefix. Nested harvesting records this link; seeds
    found by other passes did not. Returns the number of links made.
    """
    linked = 0
    for res in pool.all_resources():
        op_parts = [p for p in res.operation_path.strip("/").split("/") if p]
        item_parts = [p for p in res.item_path.strip("/").split("/") if p]
        if res.parent_id or len(op_parts) != len(item_parts) or len(op_parts) < 3:
            continue
        params = [i for i, seg in enumerate(op_parts) if seg.startswith("{") and seg.endswith("}")]
        if len(params) < 2 or params[-1] != len(op_parts) - 1:
            continue
        cut = params[-2] + 1
        parent_template = "/" + "/".join(op_parts[:cut])
        if openapi.match_path("GET", "/" + "/".join(item_parts[:cut])) is None and openapi.get("GET", parent_template) is None:
            continue
        parent_path = "/" + "/".join(item_parts[:cut])
        pool.replace(res, replace(res, parent_id=item_parts[params[-2]], parent_path=parent_path))
        linked += 1
    return linked

