"""Real resource ID and request harvesting from staging or recorded traces."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.harvest_dictionary import (
    harvest_layered_response_dict,
    harvest_param_collections_by_stem,
    seed_composite_from_items,
)
from falsifyrest.grounding.harvest_nested import (
    harvest_nested_children,
)
from falsifyrest.grounding.harvest_query import harvest_query_scoped_collections
from falsifyrest.grounding.id_repair import repair_alternate_identifiers
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.parent_links import link_foreign_key_parents, link_path_parents
from falsifyrest.grounding.routes import (
    extract_items,
    extract_param_value,
    extract_resource_id,
    fill_path,
    find_item_operation,
    find_listing_alias_item_operation,
)
from falsifyrest.grounding.seed_create import pick_best_owner_entry, try_create_seed
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Operation,
    Probe,
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec


def _alias_reads_back(
    client: HTTPClient, item_op: Operation, items: list[dict[str, Any]], actor: str, next_probe_id: Any
) -> bool:
    rid = next((r for r in (extract_resource_id(i) for i in items) if r), None)
    if rid is None or not client.budget.can_afford(1):
        return False
    try:
        obs = client.send(
            Probe(next_probe_id("alias_check"), actor, "GET", fill_path(item_op.path, {item_op.path_params[-1]: rid}), tag="acquisition")
        )
    except ProtectedOperationError:
        return False
    return bool(obs.is_2xx and obs.is_json and isinstance(obs.body_json, dict) and extract_resource_id(obs.body_json) == rid)


def acquire_live_seeds(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity_binder: IdentityBinder | None = None,
    seed_pool: SeedPool | None = None,
    queries: QueryCarrier | None = None,
    priors: NamePriors | None = None,
    param_producers: list[Any] | None = None,
    disposable: bool = False,
) -> SeedPool:
    """Harvest real resources and container IDs from a live staging target across authenticated actors."""
    pool = seed_pool if seed_pool is not None else SeedPool()
    q_carrier = queries if queries is not None else QueryCarrier()
    name_priors = priors or NamePriors(enabled=True)
    self_path = identity_binder.endpoint.path if identity_binder and identity_binder.endpoint else None

    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    probe_seq = 0

    def next_probe_id(tag: str) -> str:
        nonlocal probe_seq
        probe_seq += 1
        return f"acq:{tag}:{probe_seq}"

    # 1. Harvest top-level 0-param GET collections (including container-only collections without GET /{id})
    collection_ops = [
        op
        for op in openapi.operations_by_method("GET")
        if not op.path_params
        and op.path != self_path
        and not name_priors.is_self_identity_path(op.path)
    ]
    all_col_paths = {op.path.rstrip("/") for op in collection_ops}

    # Track which actors see each (item_op_path, rid) to prefer unique owners over shared listings.
    seen_by: dict[tuple[str, str], list[tuple[str, Resource]]] = {}
    unmatched_col_items: list[tuple[str, str | None, str, dict[str, Any]]] = []
    query_scoped_candidates: list[Operation] = []
    mandatory_scope_paths: set[str] = set()

    for col_op in collection_ops:
        item_op = find_item_operation(openapi, col_op.path)
        alias_unverified = False
        if item_op is None:
            item_op = find_listing_alias_item_operation(openapi, col_op.path)
            alias_unverified = item_op is not None
        col_norm = col_op.path.rstrip("/")
        # Skip sub-endpoints under an existing 0-param collection when they have no item route (e.g. /items/export)
        if item_op is None and any(
            p != col_norm and col_norm.startswith(p + "/") for p in all_col_paths
        ):
            continue

        found_items_here = False
        saw_client_error = False
        for actor in auth_actors:
            if not client.budget.can_afford(1):
                break
            try:
                obs = client.send(Probe(next_probe_id("list"), actor.name, "GET", col_op.path, tag="acquisition"))
            except ProtectedOperationError:
                continue
            if obs.status_code is not None and 400 <= obs.status_code < 500:
                saw_client_error = True
                continue
            if not obs.is_2xx or not obs.is_json or obs.is_html:
                continue
            items = extract_items(obs.body_json)
            if alias_unverified and item_op is not None and items:
                # A word-named listing pairs with <base>/{id} only once one listed id reads back there.
                if not _alias_reads_back(client, item_op, items, actor.name, next_probe_id):
                    item_op = None
                alias_unverified = False
            if not items and disposable and item_op is not None and not col_op.query_params:
                created = try_create_seed(client, openapi, col_op.path, item_op, actor.name, actor.tenant, next_probe_id)
                if created is not None:
                    found_items_here = True
                    pool.record_container_id(col_op.path, actor.name, created.resource_id)
                    seen_by.setdefault((item_op.path, created.resource_id), []).append((actor.name, created))
                continue
            item_param = item_op.path_params[-1] if item_op is not None else None
            for item in items:
                rid = extract_param_value(item, item_param) if item_param else extract_resource_id(item)
                if not rid:
                    continue
                found_items_here = True
                pool.record_container_id(col_op.path, actor.name, rid)
                if item_param:
                    # Keep the item's numeric id in the same collection index: FK fields name records by id.
                    alt = extract_resource_id(item)
                    if alt and alt != rid:
                        pool.record_container_id(col_op.path, actor.name, alt)
                if item_op is None:
                    unmatched_col_items.append((actor.name, actor.tenant, col_op.path, item))
                    continue
                item_path = fill_path(item_op.path, {item_op.path_params[-1]: rid})
                res = Resource(
                    resource_id=rid,
                    owner=actor.name,
                    operation_path=item_op.path,
                    item_path=item_path,
                    collection_path=col_op.path,
                    tenant=actor.tenant,
                    body=item,
                )
                seen_by.setdefault((item_op.path, rid), []).append((actor.name, res))

        if not found_items_here and col_op.query_params:
            query_scoped_candidates.append(col_op)
            if saw_client_error:
                mandatory_scope_paths.add(col_norm)

    for (_op_path, _rid), entries in seen_by.items():
        pool.add(pick_best_owner_entry(entries, identity_binder))

    if unmatched_col_items:
        seed_composite_from_items(openapi=openapi, pool=pool, raw_items=unmatched_col_items)

    # 2. Multi-level BFS nested child harvesting (up to 3 hops) + stem-based 1-param collections
    seen_child_cols: set[tuple[str, str]] = set()
    frontier = list(pool.all_resources())
    for _depth in range(3):
        if not frontier or not client.budget.can_afford(2):
            break
        frontier = harvest_nested_children(
            client=client,
            openapi=openapi,
            pool=pool,
            queries=q_carrier,
            parents=frontier,
            next_probe_id=next_probe_id,
            seen_child_cols=seen_child_cols,
        )
    if pool.stems() and client.budget.can_afford(2):
        stem_added = harvest_param_collections_by_stem(
            client=client,
            openapi=openapi,
            pool=pool,
            queries=q_carrier,
            next_probe_id=next_probe_id,
        )
        if stem_added and client.budget.can_afford(2):
            harvest_nested_children(
                client=client,
                openapi=openapi,
                pool=pool,
                queries=q_carrier,
                parents=stem_added,
                next_probe_id=next_probe_id,
                seen_child_cols=seen_child_cols,
            )

    # 3. Deterministic query-scoped collection harvesting using observed container IDs
    if query_scoped_candidates and pool.stems():
        harvest_query_scoped_collections(
            client=client,
            openapi=openapi,
            seed_pool=pool,
            queries=q_carrier,
            identity_binder=identity_binder,
            priors=name_priors,
            param_producers=param_producers,
            disposable=disposable,
            target_ops=query_scoped_candidates,
            mandatory_scope_paths=mandatory_scope_paths,
        )

    # 4. RestTestGen-style layered response dictionary pass for remaining 1-3 param GETs
    if len(pool) > 0 and client.budget.can_afford(4):
        harvest_layered_response_dict(
            client=client,
            openapi=openapi,
            pool=pool,
            queries=q_carrier,
            next_probe_id=next_probe_id,
            priors=name_priors,
        )

    repair_alternate_identifiers(client=client, pool=pool, queries=q_carrier, next_probe_id=next_probe_id)
    link_path_parents(pool, openapi)
    link_foreign_key_parents(pool, openapi)
    return pool
