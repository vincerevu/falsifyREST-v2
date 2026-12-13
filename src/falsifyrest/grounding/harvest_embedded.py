"""Harvesting of child objects embedded in parent responses."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.routes import extract_resource_id, fill_path
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Operation,
    Probe,
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec


def harvest_embedded_children(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    seed_pool: SeedPool,
    queries: QueryCarrier,
    priors: NamePriors | None = None,
) -> int:
    """Discover child seeds embedded inside parent JSON bodies (or fetched detail objects) for unseeded 1-param GETs."""
    name_priors = priors or NamePriors(enabled=True)
    unseeded_ops: list[Operation] = []
    stem_to_ops: dict[str, list[Operation]] = {}

    for op in openapi.operations_by_method("GET"):
        if len(op.path_params) != 1 or seed_pool.for_operation(op.path):
            continue
        if name_priors.is_self_identity_path(op.path):
            continue
        parts = [p for p in op.path.strip("/").split("/") if p]
        if len(parts) < 2 or not (parts[-1].startswith("{") and parts[-1].endswith("}")):
            continue
        unseeded_ops.append(op)
        seg_stem = normalize_stem(parts[-2])
        if seg_stem:
            stem_to_ops.setdefault(seg_stem, []).append(op)

    if not unseeded_ops:
        return 0

    before_count = len(seed_pool)
    probe_seq = 0

    def next_probe_id() -> str:
        nonlocal probe_seq
        probe_seq += 1
        return f"acq_emb:{probe_seq}"

    def _propagate_child_queries(target_op: Operation, child_col: str, owner: str, parent_query: dict[str, Any]) -> None:
        if not parent_query:
            return
        t_norm = target_op.path.rstrip("/")
        c_norm = child_col.rstrip("/")
        for sib in openapi.operations:
            sn = sib.path.rstrip("/")
            if sn in (t_norm, c_norm) or sn.startswith(t_norm + "/"):
                queries.record(sib.key, owner, parent_query)

    def _walk_and_extract(
        obj: Any,
        *,
        parent: Resource,
        parent_stem: str,
        parent_query: dict[str, Any],
        depth: int = 0,
    ) -> None:
        if depth > 4 or obj is None:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                k_stem = normalize_stem(str(k))
                if not k_stem:
                    continue
                candidates = stem_to_ops.get(k_stem) or (
                    stem_to_ops.get(f"{parent_stem}{k_stem}") if parent_stem else None
                )
                sub_items = (
                    [x for x in v if isinstance(x, dict)]
                    if isinstance(v, list)
                    else ([v] if isinstance(v, dict) else [])
                )
                if candidates and sub_items:
                    for target_op in candidates:
                        child_col = "/" + "/".join(target_op.path.strip("/").split("/")[:-1])
                        param_name = target_op.path_params[-1]
                        for sub in sub_items[:6]:
                            sid = extract_resource_id(sub)
                            if not sid:
                                continue
                            concrete_item = fill_path(target_op.path, {param_name: sid})
                            seed_pool.record_container_id(child_col, parent.owner, sid)
                            child_res = Resource(
                                resource_id=sid,
                                owner=parent.owner,
                                operation_path=target_op.path,
                                item_path=concrete_item,
                                collection_path=child_col,
                                parent_id=parent.resource_id,
                                parent_path=parent.item_path,
                                tenant=parent.tenant,
                                body=sub,
                            )
                            seed_pool.add(child_res)
                            _propagate_child_queries(target_op, child_col, parent.owner, parent_query)
                            _walk_and_extract(
                                sub,
                                parent=child_res,
                                parent_stem=k_stem,
                                parent_query=parent_query,
                                depth=depth + 1,
                            )
                elif sub_items:
                    for sub in sub_items[:4]:
                        _walk_and_extract(
                            sub,
                            parent=parent,
                            parent_stem=k_stem,
                            parent_query=parent_query,
                            depth=depth + 1,
                        )
        elif isinstance(obj, list):
            for item in obj[:4]:
                _walk_and_extract(
                    item,
                    parent=parent,
                    parent_stem=parent_stem,
                    parent_query=parent_query,
                    depth=depth + 1,
                )

    existing_parents = list(seed_pool.all_resources())
    # 1. Walk already-harvested list bodies first (0 extra HTTP requests)
    for res in existing_parents:
        p_query = queries.queries_for(f"GET {res.operation_path}", res.owner)
        p_stem = normalize_stem(res.collection_path or res.operation_path)
        _walk_and_extract(res.body, parent=res, parent_stem=p_stem, parent_query=p_query)

    # 2. For operations still unseeded, fetch up to 2 owner item details per seeded operation
    still_unseeded = [op for op in unseeded_ops if not seed_pool.for_operation(op.path)]
    if still_unseeded:
        fetched_per_op: dict[str, set[str]] = {}
        for res in existing_parents:
            owners_done = fetched_per_op.setdefault(res.operation_path, set())
            if len(owners_done) >= 2 or res.owner in owners_done:
                continue
            if not client.budget.can_afford(1):
                break
            owners_done.add(res.owner)
            p_query = queries.queries_for(f"GET {res.operation_path}", res.owner)
            try:
                obs = client.send(
                    Probe(next_probe_id(), res.owner, "GET", res.item_path, query=p_query, tag="acquisition")
                )
            except ProtectedOperationError:
                continue
            if obs.is_2xx and obs.is_json and not obs.is_html and isinstance(obs.body_json, dict):
                p_stem = normalize_stem(res.collection_path or res.operation_path)
                _walk_and_extract(obs.body_json, parent=res, parent_stem=p_stem, parent_query=p_query)

    return len(seed_pool) - before_count
