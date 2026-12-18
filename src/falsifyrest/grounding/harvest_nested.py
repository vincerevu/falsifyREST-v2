"""Breadth-first harvesting of nested child collections under acquired parents."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.routes import (
    extract_listing_items,
    extract_param_value,
    extract_resource_id,
    fill_path,
    find_item_operation,
    find_item_sub_gets,
    find_nested_child_collections,
)
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.vocabulary import DIRECT_USER_PARAM_WORDS
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Operation,
    Probe,
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec


def is_direct_user_filter_param(param_name: str) -> bool:
    low = param_name.lower()
    return any(word in low for word in DIRECT_USER_PARAM_WORDS)


def extract_producer_field(item: Any, field: str) -> str:
    if isinstance(item, dict):
        return str(item.get(field, "") or "").strip()
    return str(getattr(item, field, "") or "").strip()


def propagate_scope_query(
    openapi: OpenAPISpec,
    queries: QueryCarrier,
    *,
    col_op: Operation,
    item_op: Operation | None,
    actor: str,
    qp_name: str,
    cid: str,
    mandatory_scope: bool,
) -> None:
    """Record an accepted query scope for ``col_op`` and its matching resource sibling operations."""
    query = {qp_name: cid}
    queries.record(col_op.key, actor, query)
    col_norm = col_op.path.rstrip("/")
    item_norm = item_op.path.rstrip("/") if item_op is not None else None
    for sib in openapi.operations:
        sib_norm = sib.path.rstrip("/")
        is_sibling = sib_norm == col_norm or (
            item_norm is not None and (sib_norm == item_norm or sib_norm.startswith(item_norm + "/"))
        )
        if not is_sibling:
            continue
        declares_param = any(str(qp.get("name", "")) == qp_name for qp in sib.query_params)
        if declares_param or mandatory_scope:
            queries.record(sib.key, actor, query)


def find_flat_item_operations(openapi: OpenAPISpec, child_col_path: str) -> list[Operation]:
    """Find flat 1-param ``GET .../<stem>/{id}`` routes matching a nested child collection's resource stem."""
    segs = [s for s in child_col_path.strip("/").split("/") if s and not (s.startswith("{") and s.endswith("}"))]
    if not segs:
        return []
    target_stem = normalize_stem(segs[-1])
    if not target_stem:
        return []
    matches: list[Operation] = []
    for op in openapi.operations_by_method("GET"):
        if len(op.path_params) != 1:
            continue
        parts = [p for p in op.path.strip("/").split("/") if p]
        if len(parts) < 2 or not (parts[-1].startswith("{") and parts[-1].endswith("}")):
            continue
        if normalize_stem(parts[-2]) == target_stem:
            matches.append(op)
    return matches


def _segment_param(template: str, index: int) -> str | None:
    """Name of the path parameter at segment ``index`` of ``template`` (None when that segment is literal)."""
    segs = [x for x in template.strip("/").split("/") if x]
    if index < len(segs) and segs[index].startswith("{") and segs[index].endswith("}"):
        return segs[index][1:-1]
    return None


def _parent_name_prefixes(parent: Resource) -> tuple[str, ...]:
    """Values a child name may be prefixed with (``<parent>/<child>`` names): the parent's id and name fields."""
    prefixes = [parent.resource_id]
    if isinstance(parent.body, dict):
        for key in ("name", "slug", "key"):
            val = parent.body.get(key)
            if isinstance(val, str) and val.strip():
                prefixes.append(val.strip())
    return tuple(prefixes)


# Parents of one operation and owner whose child collections are read. Child objects often exist on only
# some parents (a comment on one task), so a few more parents find them at a small request cost.
MAX_PARENTS_PER_OP_OWNER = 6


def harvest_nested_children(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    queries: QueryCarrier,
    parents: list[Resource],
    next_probe_id: Any,
    max_children_per_parent: int = 4,
    seen_child_cols: set[tuple[str, str]] | None = None,
) -> list[Resource]:
    added: list[Resource] = []
    visited_cols = seen_child_cols if seen_child_cols is not None else set()
    # Bound per-(operation_path, owner) parent expansion so huge seed sets don't exhaust budget
    expanded_per_op_owner: dict[tuple[str, str], int] = {}
    for parent in parents:
        key = (parent.operation_path, parent.owner)
        if expanded_per_op_owner.get(key, 0) >= MAX_PARENTS_PER_OP_OWNER:
            continue
        parent_op = openapi.get("GET", parent.operation_path)
        if parent_op is None or not parent_op.path_params:
            continue
        parent_params = openapi.extract_path_params(parent.operation_path, parent.item_path)
        if not parent_params:
            parent_params = {parent_op.path_params[-1]: parent.resource_id}
        child_cols = find_nested_child_collections(openapi, parent.operation_path)
        if not child_cols:
            continue
        expanded_per_op_owner[key] = expanded_per_op_owner.get(key, 0) + 1
        for child_col_op in child_cols:
            child_item_op = find_item_operation(openapi, child_col_op.path)
            flat_item_ops = [] if child_item_op is not None else find_flat_item_operations(openapi, child_col_op.path)
            # A listing of records that have no read route of their own but own sub-reads (``.../tasks/{id}/log``):
            # each listed id binds that sub-read.
            leaf_ops = (
                find_item_sub_gets(openapi, child_col_op.path.rstrip("/") + "/{*}")
                if child_item_op is None and not flat_item_ops
                else []
            )
            if (child_item_op is None and not flat_item_ops and not leaf_ops) or not client.budget.can_afford(1):
                continue
            # Match parent param names (including aliases like project_id vs pk)
            col_fill: dict[str, str] = {}
            for pname in child_col_op.path_params:
                if pname in parent_params:
                    col_fill[pname] = parent_params[pname]
                elif len(parent_op.path_params) == len(child_col_op.path_params):
                    idx = child_col_op.path_params.index(pname)
                    col_fill[pname] = parent_params.get(parent_op.path_params[idx], parent.resource_id)
                else:
                    col_fill[pname] = parent.resource_id
            concrete_col = fill_path(child_col_op.path, col_fill)
            if "{" in concrete_col or (parent.owner, concrete_col) in visited_cols:
                continue
            visited_cols.add((parent.owner, concrete_col))
            child_query = queries.queries_for(child_col_op.key, parent.owner)
            try:
                obs = client.send(
                    Probe(
                        next_probe_id("child_list"),
                        parent.owner,
                        "GET",
                        concrete_col,
                        query=child_query,
                        tag="acquisition",
                    )
                )
            except ProtectedOperationError:
                continue
            if not obs.is_2xx or not obs.is_json or obs.is_html:
                continue
            count_here = 0
            col_depth = len([x for x in child_col_op.path.strip("/").split("/") if x])
            item_param = (
                (child_item_op or flat_item_ops[0]).path_params[-1]
                if child_item_op is not None or flat_item_ops
                else _segment_param(leaf_ops[0].path, col_depth)
            )
            prefixes = _parent_name_prefixes(parent)
            for item in extract_listing_items(obs.body_json):
                cid = extract_param_value(item, item_param, strip_prefixes=prefixes)
                if not cid:
                    continue
                pool.record_fk_id(cid, extract_resource_id(item) or cid)
                pool.record_container_id(concrete_col, parent.owner, cid)
                pool.record_container_id(child_col_op.path, parent.owner, cid)
                if child_item_op is not None:
                    child_param_name = child_item_op.path_params[-1]
                    item_fill = {**col_fill, child_param_name: cid}
                    concrete_item = fill_path(child_item_op.path, item_fill)
                    if "{" not in concrete_item:
                        child_res = Resource(
                            resource_id=cid,
                            owner=parent.owner,
                            operation_path=child_item_op.path,
                            item_path=concrete_item,
                            collection_path=concrete_col,
                            parent_id=parent.resource_id,
                            parent_path=parent.item_path,
                            tenant=parent.tenant,
                            body=item,
                        )
                        pool.add(child_res)
                        added.append(child_res)
                elif leaf_ops:
                    col_segs = [x for x in concrete_col.strip("/").split("/") if x]
                    for leaf_op in leaf_ops[:4]:
                        op_segs = [x for x in leaf_op.path.strip("/").split("/") if x]
                        concrete_leaf = "/" + "/".join([*col_segs, cid, *op_segs[col_depth + 1 :]])
                        if "{" in concrete_leaf:
                            continue
                        child_res = Resource(
                            resource_id=cid,
                            owner=parent.owner,
                            operation_path=leaf_op.path,
                            item_path=concrete_leaf,
                            collection_path=concrete_col,
                            parent_id=parent.resource_id,
                            parent_path=parent.item_path,
                            tenant=parent.tenant,
                            body=item,
                        )
                        pool.add(child_res)
                        added.append(child_res)
                else:
                    for flat_op in flat_item_ops[:2]:
                        flat_col = "/" + "/".join(flat_op.path.strip("/").split("/")[:-1])
                        concrete_item = fill_path(flat_op.path, {flat_op.path_params[-1]: cid})
                        if "{" in concrete_item:
                            continue
                        pool.record_container_id(flat_col, parent.owner, cid)
                        child_res = Resource(
                            resource_id=cid,
                            owner=parent.owner,
                            operation_path=flat_op.path,
                            item_path=concrete_item,
                            collection_path=flat_col,
                            parent_id=parent.resource_id,
                            parent_path=parent.item_path,
                            tenant=parent.tenant,
                            body=item,
                        )
                        pool.add(child_res)
                        added.append(child_res)
                count_here += 1
                if count_here >= max_children_per_parent:
                    break
    return added
