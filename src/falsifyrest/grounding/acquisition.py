"""Real resource ID and request harvesting from staging or recorded traces."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import ID_FIELD_NAMES, NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Operation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec, generate_multipart, generate_payload


def extract_items(body_json: Any) -> list[dict[str, Any]]:
    """Extract a list of item objects from bare JSON arrays or wrapped collection envelopes."""
    if isinstance(body_json, list):
        return [item for item in body_json if isinstance(item, dict)]
    if isinstance(body_json, dict):
        for key in ("items", "data", "results", "records", "entries", "rows"):
            val = body_json.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
        # Fallback: single list-of-dicts value anywhere at top level
        list_vals = [
            v
            for v in body_json.values()
            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)
        ]
        if len(list_vals) == 1:
            return list(list_vals[0])
    return []


def extract_resource_id(item: Any) -> str | None:
    """Extract a stable scalar identifier from a single JSON object (or wrapped object)."""
    if not isinstance(item, dict):
        return None
    for key in ID_FIELD_NAMES:
        val = item.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
            return str(val).strip()
    # Check one wrapper layer (e.g. {"data": {"id": ...}})
    for wrap_key in ("data", "item", "result", "record"):
        nested = item.get(wrap_key)
        if isinstance(nested, dict):
            found = extract_resource_id(nested)
            if found:
                return found
    return None


def find_item_operation(openapi: OpenAPISpec, collection_path: str) -> Operation | None:
    """Find ``GET <collection_path>/{id}`` corresponding to ``collection_path``."""
    base = collection_path.rstrip("/")
    for op in openapi.operations_by_method("GET"):
        op_path = op.path.rstrip("/")
        if op_path.startswith(base + "/") and len(op.path_params) == len(
            [seg for seg in op_path.split("/") if seg.startswith("{") and seg.endswith("}")]
        ):
            remainder = op_path[len(base) + 1 :]
            if remainder.startswith("{") and remainder.endswith("}") and "/" not in remainder:
                return op
    return None


def find_nested_child_collections(openapi: OpenAPISpec, parent_item_template: str) -> list[Operation]:
    """Find ``GET <parent_item_template>/<child>`` collections under a parent item template."""
    prefix = parent_item_template.rstrip("/") + "/"
    results: list[Operation] = []
    for op in openapi.operations_by_method("GET"):
        if op.path.startswith(prefix):
            tail = op.path[len(prefix) :].strip("/")
            if tail and "/" not in tail and not tail.startswith("{"):
                results.append(op)
    return results


def find_item_post_actions(
    openapi: OpenAPISpec,
    item_template: str,
    priors: NamePriors | None = None,
) -> list[Operation]:
    """Find ``POST <item_template>/<subaction>`` operations (excluding membership grant routes)."""
    name_priors = priors or NamePriors(enabled=True)
    prefix = item_template.rstrip("/") + "/"
    actions: list[Operation] = []
    for op in openapi.operations_by_method("POST"):
        if not op.path.startswith(prefix):
            continue
        tail = op.path[len(prefix) :].strip("/")
        if not tail or "/" in tail or tail.startswith("{"):
            continue
        if name_priors.is_membership_path(op.path):
            continue
        actions.append(op)
    return actions


def _pick_best_owner_entry(
    entries: list[tuple[str, Resource]],
    identity_binder: IdentityBinder | None,
) -> Resource:
    """When multiple actors observe the same resource in a listing, prefer its verified owner."""
    if len(entries) == 1 or identity_binder is None:
        return entries[0][1]

    owner_keys = ("creatorid", "ownerid", "userid", "authorid", "createdby", "creator", "owner")
    for actor_name, res in entries:
        ident = identity_binder.verify(actor_name)
        if ident is None or not isinstance(res.body, dict):
            continue
        for k, v in res.body.items():
            if k.lower() in owner_keys and str(v).strip() == ident.principal:
                return res
    return entries[0][1]


def _fill_path(template: str, params: dict[str, str]) -> str:
    result = template
    for k, v in params.items():
        result = result.replace(f"{{{k}}}", v)
    return result


def acquire_from_trace(
    *,
    trace_path: Path,
    openapi: OpenAPISpec,
    seed_pool: SeedPool,
    queries: QueryCarrier,
    tenants: dict[str, str | None] | None = None,
) -> SeedPool:
    """Harvest real resources and accepted queries from a recorded JSONL trace file."""
    tenants = tenants or {}
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        entry = json.loads(line)
        actor = str(entry.get("actor", "")).strip()
        method = str(entry.get("method", "GET")).upper()
        path = str(entry.get("path", "")).strip()
        status = entry.get("status")
        if not actor or not path or not (isinstance(status, int) and 200 <= status < 300):
            continue
        op = openapi.match_path(method, path)
        if op is None:
            continue
        if isinstance(entry.get("query"), dict):
            queries.record(op.key, actor, entry["query"])
        body_json = entry.get("response_body")
        if method == "GET" and op.path_params and isinstance(body_json, dict):
            params = openapi.extract_path_params(op.path, path)
            rid = extract_resource_id(body_json) or (params[op.path_params[-1]] if params else None)
            if rid:
                collection_path = "/" + "/".join(op.path.strip("/").split("/")[:-1])
                seed_pool.add(
                    Resource(
                        resource_id=rid,
                        owner=actor,
                        operation_path=op.path,
                        item_path=path.split("?", 1)[0],
                        collection_path=collection_path,
                        tenant=tenants.get(actor),
                        body=body_json,
                    )
                )
        elif method == "GET" and not op.path_params:
            item_op = find_item_operation(openapi, op.path)
            if item_op is None:
                continue
            for item in extract_items(body_json):
                rid = extract_resource_id(item)
                if not rid:
                    continue
                item_path = _fill_path(item_op.path, {item_op.path_params[-1]: rid})
                seed_pool.add(
                    Resource(
                        resource_id=rid,
                        owner=actor,
                        operation_path=item_op.path,
                        item_path=item_path,
                        collection_path=op.path,
                        tenant=tenants.get(actor),
                        body=item,
                    )
                )
    return seed_pool


def acquire_live_seeds(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity_binder: IdentityBinder | None = None,
    seed_pool: SeedPool | None = None,
    queries: QueryCarrier | None = None,
    priors: NamePriors | None = None,
    disposable: bool = False,
) -> SeedPool:
    """Harvest real resources from a live staging target across all authenticated actors."""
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

    # 1. Harvest top-level 0-param GET collections
    collection_ops = [
        op
        for op in openapi.operations_by_method("GET")
        if not op.path_params
        and op.path != self_path
        and not name_priors.is_self_identity_path(op.path)
    ]

    # Track which actors see each (item_op_path, rid) to prefer unique owners over shared listings.
    seen_by: dict[tuple[str, str], list[tuple[str, Resource]]] = {}

    for col_op in collection_ops:
        item_op = find_item_operation(openapi, col_op.path)
        if item_op is None:
            continue
        for actor in auth_actors:
            if not client.budget.can_afford(1):
                break
            try:
                obs = client.send(Probe(next_probe_id("list"), actor.name, "GET", col_op.path, tag="acquisition"))
            except ProtectedOperationError:
                continue
            if not obs.is_2xx or not obs.is_json or obs.is_html:
                continue
            items = extract_items(obs.body_json)
            if not items and disposable:
                created = _try_create_seed(client, openapi, col_op.path, item_op, actor.name, actor.tenant, next_probe_id)
                if created is not None:
                    seen_by.setdefault((item_op.path, created.resource_id), []).append((actor.name, created))
                continue
            for item in items:
                rid = extract_resource_id(item)
                if not rid:
                    continue
                item_path = _fill_path(item_op.path, {item_op.path_params[-1]: rid})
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

    for (_op_path, _rid), entries in seen_by.items():
        pool.add(_pick_best_owner_entry(entries, identity_binder))

    # 2. Harvest one level of nested child collections under discovered parent resources
    parents = list(pool.all_resources())
    for parent in parents:
        parent_op = openapi.get("GET", parent.operation_path)
        if parent_op is None or not parent_op.path_params:
            continue
        parent_param_name = parent_op.path_params[-1]
        for child_col_op in find_nested_child_collections(openapi, parent.operation_path):
            child_item_op = find_item_operation(openapi, child_col_op.path)
            if child_item_op is None or not client.budget.can_afford(1):
                continue
            concrete_col = _fill_path(child_col_op.path, {parent_param_name: parent.resource_id})
            try:
                obs = client.send(
                    Probe(next_probe_id("child_list"), parent.owner, "GET", concrete_col, tag="acquisition")
                )
            except ProtectedOperationError:
                continue
            if not obs.is_2xx or not obs.is_json or obs.is_html:
                continue
            for item in extract_items(obs.body_json):
                cid = extract_resource_id(item)
                if not cid:
                    continue
                child_param_name = child_item_op.path_params[-1]
                concrete_item = _fill_path(
                    child_item_op.path,
                    {parent_param_name: parent.resource_id, child_param_name: cid},
                )
                pool.add(
                    Resource(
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
                )

    _ = q_carrier  # Reserved for query-param extraction during acquisition
    return pool


def _try_create_seed(
    client: HTTPClient,
    openapi: OpenAPISpec,
    collection_path: str,
    item_op: Operation,
    owner: str,
    tenant: str | None,
    next_id: Any,
) -> Resource | None:
    post_op = openapi.get("POST", collection_path)
    if post_op is None or not client.budget.can_afford(1):
        return None
    seed = f"seed_{owner}"
    try:
        if "multipart/form-data" in post_op.request_media_type.lower():
            form_data, files = generate_multipart(post_op.request_schema, seed=seed)
            obs = client.send(
                Probe(next_id("create"), owner, "POST", collection_path, body=form_data or None, files=files, tag="acquisition_create")
            )
        else:
            payload = generate_payload(post_op.request_schema, seed=seed, required_only=True)
            obs = client.send(
                Probe(next_id("create"), owner, "POST", collection_path, body=payload, tag="acquisition_create")
            )
    except ProtectedOperationError:
        return None
    if not obs.is_2xx or not isinstance(obs.body_json, dict):
        return None
    rid = extract_resource_id(obs.body_json)
    if not rid:
        return None
    item_path = _fill_path(item_op.path, {item_op.path_params[-1]: rid})
    return Resource(
        resource_id=rid,
        owner=owner,
        operation_path=item_op.path,
        item_path=item_path,
        collection_path=collection_path,
        tenant=tenant,
        body=obs.body_json,
    )
