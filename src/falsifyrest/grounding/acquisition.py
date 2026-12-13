"""Real resource ID and request harvesting from staging or recorded traces."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import ID_FIELD_NAMES, NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    OBJECT_WRAPPER_KEYS,
    Operation,
    Probe,
    Resource,
    extract_collection_list,
)
from falsifyrest.substrate.openapi import OpenAPISpec, generate_multipart, generate_payload

_DIRECT_USER_PARAM_WORDS: tuple[str, ...] = ("creator", "owner", "user", "author")


def extract_items(body_json: Any) -> list[dict[str, Any]]:
    """Extract a list of item objects from bare JSON arrays or wrapped collection envelopes."""
    items = extract_collection_list(body_json)
    if items is None:
        return []
    return [item for item in items if isinstance(item, dict)]


def extract_resource_id(item: Any) -> str | None:
    """Extract a stable scalar identifier from a single JSON object (or wrapped object)."""
    if not isinstance(item, dict):
        return None
    for key in ID_FIELD_NAMES:
        val = item.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
            return str(val).strip()
    for wrap_key in OBJECT_WRAPPER_KEYS:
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


def _normalize_template_params(template: str) -> str:
    """Normalize ``{param_name}`` placeholders to ``{*}`` for alias-agnostic prefix matching."""
    return "/".join(
        "{*}" if seg.startswith("{") and seg.endswith("}") else seg
        for seg in template.strip("/").split("/")
        if seg
    )


def _match_normalized_prefix(op_path: str, parent_item_template: str) -> str | None:
    """Return the remaining suffix after ``parent_item_template`` (matching param positions regardless of alias)."""
    parent_norm = _normalize_template_params(parent_item_template)
    op_norm = _normalize_template_params(op_path)
    if not parent_norm or not op_norm.startswith(parent_norm + "/"):
        return None
    parent_segs = [s for s in parent_item_template.strip("/").split("/") if s]
    op_segs = [s for s in op_path.strip("/").split("/") if s]
    if len(op_segs) <= len(parent_segs):
        return None
    return "/".join(op_segs[len(parent_segs) :])


def find_nested_child_collections(openapi: OpenAPISpec, parent_item_template: str) -> list[Operation]:
    """Find ``GET <parent_item_template>/<child>`` collections under a parent item template."""
    results: list[Operation] = []
    for op in openapi.operations_by_method("GET"):
        tail = _match_normalized_prefix(op.path, parent_item_template)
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
    actions: list[Operation] = []
    for op in openapi.operations_by_method("POST"):
        tail = _match_normalized_prefix(op.path, item_template)
        if not tail or "/" in tail or tail.startswith("{"):
            continue
        if name_priors.is_membership_path(op.path):
            continue
        actions.append(op)
    return actions


def find_item_sub_gets(
    openapi: OpenAPISpec,
    item_template: str,
    priors: NamePriors | None = None,
) -> list[Operation]:
    """Find static read sub-routes ``GET <item_template>/<subpath>`` that do not have their own item route."""
    name_priors = priors or NamePriors(enabled=True)
    results: list[Operation] = []
    for op in openapi.operations_by_method("GET"):
        tail = _match_normalized_prefix(op.path, item_template)
        if not tail or "/" in tail or tail.startswith("{"):
            continue
        if name_priors.is_self_identity_path(op.path):
            continue
        # Only include leaf sub-GETs (collections with their own /{id} are already harvested as child collections)
        if find_item_operation(openapi, op.path) is not None:
            continue
        results.append(op)
    return results


def find_association_pairs(
    openapi: OpenAPISpec,
    parent_item_template: str,
) -> list[tuple[str, Operation | None, Operation | None]]:
    """Find 2-param association routes ``POST``/``DELETE <parent_item_template>/<rel>/{childId}``."""
    by_path: dict[str, dict[str, Operation]] = {}
    for method in ("POST", "DELETE"):
        for op in openapi.operations_by_method(method):
            tail = _match_normalized_prefix(op.path, parent_item_template)
            if not tail:
                continue
            tail_parts = [p for p in tail.split("/") if p]
            if len(tail_parts) != 2:
                continue
            rel, child_seg = tail_parts
            if rel.startswith("{") or not (child_seg.startswith("{") and child_seg.endswith("}")):
                continue
            by_path.setdefault(op.path, {})[method] = op
    return [
        (path, ops.get("POST"), ops.get("DELETE"))
        for path, ops in sorted(by_path.items())
    ]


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
        item_op = find_item_operation(openapi, op.path) if method == "GET" else None
        if method == "GET" and item_op is not None and extract_items(body_json):
            base_params = openapi.extract_path_params(op.path, path) if op.path_params else {}
            child_param = item_op.path_params[-1]
            for item in extract_items(body_json):
                rid = extract_resource_id(item)
                if not rid:
                    continue
                filled = {**base_params, child_param: rid}
                item_path = _fill_path(item_op.path, filled)
                seed_pool.add(
                    Resource(
                        resource_id=rid,
                        owner=actor,
                        operation_path=item_op.path,
                        item_path=item_path,
                        collection_path=path.split("?", 1)[0],
                        tenant=tenants.get(actor),
                        body=item,
                    )
                )
        elif method == "GET" and op.path_params and isinstance(body_json, dict):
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
    return seed_pool


def _is_direct_user_filter_param(param_name: str) -> bool:
    low = param_name.lower()
    return any(word in low for word in _DIRECT_USER_PARAM_WORDS)


def _extract_producer_field(item: Any, field: str) -> str:
    if isinstance(item, dict):
        return str(item.get(field, "") or "").strip()
    return str(getattr(item, field, "") or "").strip()


def _propagate_scope_query(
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


def _find_flat_item_operations(openapi: OpenAPISpec, child_col_path: str) -> list[Operation]:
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


def _harvest_nested_children(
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
        if expanded_per_op_owner.get(key, 0) >= 3:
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
            flat_item_ops = [] if child_item_op is not None else _find_flat_item_operations(openapi, child_col_op.path)
            if (child_item_op is None and not flat_item_ops) or not client.budget.can_afford(1):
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
            concrete_col = _fill_path(child_col_op.path, col_fill)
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
            for item in extract_items(obs.body_json):
                cid = extract_resource_id(item)
                if not cid:
                    continue
                pool.record_container_id(concrete_col, parent.owner, cid)
                pool.record_container_id(child_col_op.path, parent.owner, cid)
                if child_item_op is not None:
                    child_param_name = child_item_op.path_params[-1]
                    item_fill = {**col_fill, child_param_name: cid}
                    concrete_item = _fill_path(child_item_op.path, item_fill)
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
                else:
                    for flat_op in flat_item_ops[:2]:
                        flat_col = "/" + "/".join(flat_op.path.strip("/").split("/")[:-1])
                        concrete_item = _fill_path(flat_op.path, {flat_op.path_params[-1]: cid})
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


def _collect_response_dict(pool: SeedPool) -> dict[str, dict[str, list[str]]]:
    """Build per-actor ``normalized_field_key -> [real_values]`` dictionary from all harvested bodies."""
    rdict: dict[str, dict[str, list[str]]] = {}

    def _add(actor: str, key: str, val: Any) -> None:
        if not isinstance(val, (str, int)) or isinstance(val, bool):
            return
        s = str(val).strip()
        if not s or "/" in s or len(s) > 80:
            return
        k = key.lower().replace("-", "_")
        bucket = rdict.setdefault(actor, {}).setdefault(k, [])
        if s not in bucket and len(bucket) < 8:
            bucket.append(s)

    def _walk(actor: str, obj: Any, parent_key: str = "", depth: int = 0) -> None:
        if depth > 3 or obj is None:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    if kl in ("id", "uuid", "_id", "slug", "key") or kl.endswith(("_id", "id", "_uuid", "uuid", "_slug", "slug")):
                        _add(actor, kl, v)
                        if parent_key and kl in ("id", "uuid", "_id"):
                            _add(actor, f"{parent_key}_id", v)
                            _add(actor, normalize_stem(parent_key), v)
                elif isinstance(v, dict):
                    _walk(actor, v, parent_key=kl, depth=depth + 1)
                elif isinstance(v, list):
                    for item in v[:4]:
                        if isinstance(item, dict):
                            _walk(actor, item, parent_key=kl, depth=depth + 1)

    for res in pool.all_resources():
        _add(res.owner, "id", res.resource_id)
        stem = normalize_stem(res.collection_path or res.operation_path)
        if stem:
            _add(res.owner, stem, res.resource_id)
            _add(res.owner, f"{stem}_id", res.resource_id)
        if isinstance(res.body, dict):
            _walk(res.owner, res.body)
    return rdict


def _resolve_param_candidates(
    pname: str,
    actor: str,
    rdict: dict[str, dict[str, list[str]]],
    pool: SeedPool,
) -> list[str]:
    """Resolve candidate real IDs for an OpenAPI path parameter from the layered response dictionary."""
    actor_map = rdict.get(actor, {})
    low = pname.lower().replace("-", "_")
    stem = normalize_stem(pname)
    out: list[str] = []
    for k in (low, f"{stem}_id" if stem else "", stem):
        if k and k in actor_map:
            for v in actor_map[k]:
                if v not in out:
                    out.append(v)
    for v in pool.ids_for_stem(pname, actor=actor):
        if v not in out:
            out.append(v)
    return out[:3]


def _harvest_layered_response_dict(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    queries: QueryCarrier,
    next_probe_id: Any,
    priors: NamePriors | None = None,
    max_layers: int = 2,
) -> int:
    """RestTestGen-style layered response dictionary: sort unseeded GETs by param count (1->2->3) and harvest."""
    name_priors = priors or NamePriors(enabled=True)
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    before = len(pool)
    visited: set[tuple[str, str]] = set()

    for _layer in range(max_layers):
        rdict = _collect_response_dict(pool)
        if not rdict:
            break
        candidates = sorted(
            [
                op
                for op in openapi.operations_by_method("GET")
                if 1 <= len(op.path_params) <= 3
                and not pool.for_operation(op.path)
                and not name_priors.is_self_identity_path(op.path)
            ],
            key=lambda o: (len(o.path_params), o.path),
        )
        added_this_layer = 0
        for op in candidates:
            if not client.budget.can_afford(1):
                return len(pool) - before
            parts = [p for p in op.path.strip("/").split("/") if p]
            ends_with_param = bool(parts) and parts[-1].startswith("{") and parts[-1].endswith("}")
            child_item_op = None if ends_with_param else find_item_operation(openapi, op.path)
            if child_item_op is not None and pool.for_operation(child_item_op.path):
                continue
            for actor in auth_actors[:3]:
                param_vals: dict[str, str] = {}
                ok = True
                for idx_p, pname in enumerate(op.path_params):
                    cands = _resolve_param_candidates(pname, actor.name, rdict, pool)
                    if not cands:
                        ok = False
                        break
                    param_vals[pname] = cands[0]
                    if idx_p > 0 and param_vals[pname] == param_vals.get(op.path_params[idx_p - 1]) and len(cands) > 1:
                        param_vals[pname] = cands[1]
                if not ok:
                    continue
                concrete = _fill_path(op.path, param_vals)
                if "{" in concrete or (actor.name, concrete) in visited:
                    continue
                visited.add((actor.name, concrete))
                if not client.budget.can_afford(1):
                    return len(pool) - before
                q = queries.queries_for(op.key, actor.name)
                try:
                    obs = client.send(Probe(next_probe_id("rdict"), actor.name, "GET", concrete, query=q, tag="acquisition"))
                except ProtectedOperationError:
                    continue
                if not obs.is_2xx or not obs.is_json or obs.is_html:
                    continue
                if ends_with_param and isinstance(obs.body_json, dict):
                    rid = extract_resource_id(obs.body_json) or param_vals[op.path_params[-1]]
                    col_path = "/" + "/".join(concrete.strip("/").split("/")[:-1])
                    pool.record_container_id(col_path, actor.name, rid)
                    pool.add(
                        Resource(
                            resource_id=rid,
                            owner=actor.name,
                            operation_path=op.path,
                            item_path=concrete,
                            collection_path=col_path,
                            tenant=actor.tenant,
                            body=obs.body_json,
                        )
                    )
                    added_this_layer += 1
                elif child_item_op is not None:
                    for item in extract_items(obs.body_json)[:4]:
                        item_rid = extract_resource_id(item)
                        if not item_rid:
                            continue
                        pool.record_container_id(concrete, actor.name, item_rid)
                        item_fill = {**param_vals, child_item_op.path_params[-1]: item_rid}
                        c_item = _fill_path(child_item_op.path, item_fill)
                        if "{" in c_item:
                            continue
                        pool.add(
                            Resource(
                                resource_id=item_rid,
                                owner=actor.name,
                                operation_path=child_item_op.path,
                                item_path=c_item,
                                collection_path=concrete,
                                tenant=actor.tenant,
                                body=item,
                            )
                        )
                        added_this_layer += 1
        if added_this_layer == 0:
            break
    return len(pool) - before


def _harvest_param_collections_by_stem(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    queries: QueryCarrier,
    next_probe_id: Any,
    max_items_per_col: int = 4,
) -> list[Resource]:
    """Harvest 1-param GET collections (e.g. /tables/{tableId}/records) whose param stem is in ``seed_pool``."""
    added: list[Resource] = []
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    for col_op in openapi.operations_by_method("GET"):
        if len(col_op.path_params) != 1:
            continue
        parts = [p for p in col_op.path.strip("/").split("/") if p]
        if not parts or (parts[-1].startswith("{") and parts[-1].endswith("}")):
            continue
        child_item_op = find_item_operation(openapi, col_op.path)
        if child_item_op is None or pool.for_operation(child_item_op.path):
            continue
        pname = col_op.path_params[0]
        if not pname:
            continue
        for actor in auth_actors:
            cids = pool.ids_for_stem(pname, actor=actor.name)
            if not cids:
                continue
            for cid in cids[:2]:
                if not client.budget.can_afford(1):
                    return added
                concrete_col = _fill_path(col_op.path, {pname: cid})
                if "{" in concrete_col:
                    continue
                q = queries.queries_for(col_op.key, actor.name)
                try:
                    obs = client.send(
                        Probe(next_probe_id("stem_col"), actor.name, "GET", concrete_col, query=q, tag="acquisition")
                    )
                except ProtectedOperationError:
                    continue
                if not obs.is_2xx or not obs.is_json or obs.is_html:
                    continue
                count_here = 0
                for item in extract_items(obs.body_json):
                    rid = extract_resource_id(item)
                    if not rid:
                        continue
                    pool.record_container_id(concrete_col, actor.name, rid)
                    concrete_item = _fill_path(
                        child_item_op.path,
                        {pname: cid, child_item_op.path_params[-1]: rid},
                    )
                    if "{" in concrete_item:
                        continue
                    res = Resource(
                        resource_id=rid,
                        owner=actor.name,
                        operation_path=child_item_op.path,
                        item_path=concrete_item,
                        collection_path=concrete_col,
                        parent_id=cid,
                        tenant=actor.tenant,
                        body=item,
                    )
                    pool.add(res)
                    added.append(res)
                    count_here += 1
                    if count_here >= max_items_per_col:
                        break
    return added


def _extract_named_param_value(item: dict[str, Any], param_name: str) -> str | None:
    """Resolve a named OpenAPI path parameter (e.g. owner, repo, org, username) from a JSON item."""
    low = param_name.lower()
    direct_keys: tuple[str, ...] = (param_name, low)
    if low in ("owner", "creator", "author"):
        nested = item.get("owner") or item.get("creator") or item.get("author")
        if isinstance(nested, dict):
            for nk in ("login", "username", "name", "slug", "id"):
                nv = nested.get(nk)
                if isinstance(nv, str) and nv.strip():
                    return nv.strip()
        elif isinstance(nested, str) and nested.strip():
            return nested.strip()
    if low in ("repo", "repository", "project", "org", "organization", "team"):
        direct_keys = (param_name, low, "name", "username", "slug")
    elif low in ("username", "user"):
        direct_keys = (param_name, "username", "login")
    for k in direct_keys:
        v = item.get(k)
        if isinstance(v, str) and v.strip() and "/" not in v:
            return v.strip()
    return None


def _seed_composite_from_items(
    *,
    openapi: OpenAPISpec,
    pool: SeedPool,
    raw_items: list[tuple[str, str | None, str, dict[str, Any]]],
) -> list[Resource]:
    """Seed 1-param and 2-param named GET templates (e.g. /repos/{owner}/{repo}, /orgs/{org}) from 0-param items."""
    candidate_ops = [
        op
        for op in openapi.operations_by_method("GET")
        if 1 <= len(op.path_params) <= 2 and not pool.for_operation(op.path)
    ]
    added: list[Resource] = []
    seen_paths: set[str] = set()
    for op in candidate_ops:
        op_stem = normalize_stem(op.path)
        for owner, tenant, col_path, item in raw_items:
            col_stem = normalize_stem(col_path)
            if op_stem and col_stem and op_stem != col_stem:
                continue
            filled: dict[str, str] = {}
            ok = True
            for pname in op.path_params:
                val = _extract_named_param_value(item, pname)
                if not val:
                    ok = False
                    break
                filled[pname] = val
            if not ok:
                continue
            concrete = _fill_path(op.path, filled)
            if "{" in concrete or concrete in seen_paths:
                continue
            seen_paths.add(concrete)
            rid = filled[op.path_params[-1]]
            res = Resource(
                resource_id=rid,
                owner=owner,
                operation_path=op.path,
                item_path=concrete,
                collection_path=col_path,
                tenant=tenant,
                body=item,
            )
            pool.add(res)
            added.append(res)
    return added


def harvest_query_scoped_collections(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    seed_pool: SeedPool,
    queries: QueryCarrier,
    identity_binder: IdentityBinder | None = None,
    priors: NamePriors | None = None,
    param_producers: list[Any] | None = None,
    disposable: bool = False,
    target_ops: list[Operation] | None = None,
    mandatory_scope_paths: set[str] | None = None,
) -> int:
    """Harvest 0-param GET collections that require a container/scope query parameter.

    Resolves candidate query parameter values from ``seed_pool`` via either explicit
    ``param_producers`` (e.g. validated LLM graph edges) or deterministic stem matching.
    Returns the number of newly added resources.
    """
    name_priors = priors or NamePriors(enabled=True)
    self_path = identity_binder.endpoint.path if identity_binder and identity_binder.endpoint else None
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    mandatory_paths = mandatory_scope_paths or set()

    # Build lookup from (consumer_op_key, param_name) -> [producer_paths]
    explicit_producers: dict[tuple[str, str], list[str]] = {}
    for edge in param_producers or ():
        pin = _extract_producer_field(edge, "param_in").lower() or "query"
        if pin != "query":
            continue
        cop = _extract_producer_field(edge, "consumer_op")
        pname = _extract_producer_field(edge, "param_name")
        ppath = _extract_producer_field(edge, "producer_path")
        if cop and pname and ppath:
            explicit_producers.setdefault((cop, pname), []).append(ppath)

    if target_ops is not None:
        candidates = list(target_ops)
    else:
        candidates = [
            op
            for op in openapi.operations_by_method("GET")
            if not op.path_params
            and op.path != self_path
            and not name_priors.is_self_identity_path(op.path)
            and (op.query_params or any(k[0] == op.key for k in explicit_producers))
        ]

    probe_seq = 0

    def next_probe_id(tag: str) -> str:
        nonlocal probe_seq
        probe_seq += 1
        return f"acq_q:{tag}:{probe_seq}"

    seen_by: dict[tuple[str, str], list[tuple[str, Resource]]] = {}
    before_count = len(seed_pool)

    for col_op in candidates:
        item_op = find_item_operation(openapi, col_op.path)
        if item_op is not None and seed_pool.for_operation(item_op.path):
            continue

        # Collect candidate query param names from OpenAPI and explicit producer edges
        qp_names: list[str] = []
        for qp in col_op.query_params:
            name = str(qp.get("name", "")).strip()
            if name and name not in qp_names:
                qp_names.append(name)
        for (cop, pname) in explicit_producers:
            if cop == col_op.key and pname not in qp_names:
                qp_names.append(pname)

        mandatory_scope = col_op.path.rstrip("/") in mandatory_paths
        for qp_name in qp_names:
            explicit_paths = explicit_producers.get((col_op.key, qp_name), [])
            if not explicit_paths and _is_direct_user_filter_param(qp_name):
                continue

            matched_any = False
            for actor in auth_actors:
                if not client.budget.can_afford(1):
                    break
                cids: list[str] = []
                for ppath in explicit_paths:
                    for rid in seed_pool.ids_for_path(ppath, actor=actor.name):
                        if rid not in cids:
                            cids.append(rid)
                if not cids and not explicit_paths:
                    cids = seed_pool.ids_for_stem(qp_name, actor=actor.name)
                if not cids:
                    continue

                # Cap to 2 container IDs per actor to keep acquisition budget tight.
                for cid in cids[:2]:
                    if not client.budget.can_afford(1):
                        break
                    try:
                        obs = client.send(
                            Probe(
                                next_probe_id("qlist"),
                                actor.name,
                                "GET",
                                col_op.path,
                                query={qp_name: cid},
                                tag="acquisition",
                            )
                        )
                    except ProtectedOperationError:
                        break
                    if not obs.is_2xx or not obs.is_json or obs.is_html:
                        continue

                    matched_any = True
                    _propagate_scope_query(
                        openapi,
                        queries,
                        col_op=col_op,
                        item_op=item_op,
                        actor=actor.name,
                        qp_name=qp_name,
                        cid=cid,
                        mandatory_scope=mandatory_scope,
                    )
                    items = extract_items(obs.body_json)
                    if not items and disposable and item_op is not None:
                        created = _try_create_seed(
                            client,
                            openapi,
                            col_op.path,
                            item_op,
                            actor.name,
                            actor.tenant,
                            next_probe_id,
                            query={qp_name: cid},
                        )
                        if created is not None:
                            seed_pool.record_container_id(col_op.path, actor.name, created.resource_id)
                            seen_by.setdefault((item_op.path, created.resource_id), []).append((actor.name, created))
                            break
                        continue

                    for item in items:
                        rid_opt = extract_resource_id(item)
                        if not rid_opt:
                            continue
                        seed_pool.record_container_id(col_op.path, actor.name, rid_opt)
                        if item_op is None:
                            continue
                        item_path = _fill_path(item_op.path, {item_op.path_params[-1]: rid_opt})
                        res = Resource(
                            resource_id=rid_opt,
                            owner=actor.name,
                            operation_path=item_op.path,
                            item_path=item_path,
                            collection_path=col_op.path,
                            tenant=actor.tenant,
                            body=item,
                        )
                        seen_by.setdefault((item_op.path, rid_opt), []).append((actor.name, res))
                    if items:
                        break
            if matched_any:
                break

    newly_added: list[Resource] = []
    for (_op_path, _rid), entries in seen_by.items():
        chosen = _pick_best_owner_entry(entries, identity_binder)
        seed_pool.add(chosen)
        newly_added.append(chosen)

    if newly_added:
        _harvest_nested_children(
            client=client,
            openapi=openapi,
            pool=seed_pool,
            queries=queries,
            parents=newly_added,
            next_probe_id=next_probe_id,
        )
    return len(seed_pool) - before_count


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
            if not items and disposable and item_op is not None and not col_op.query_params:
                created = _try_create_seed(client, openapi, col_op.path, item_op, actor.name, actor.tenant, next_probe_id)
                if created is not None:
                    found_items_here = True
                    pool.record_container_id(col_op.path, actor.name, created.resource_id)
                    seen_by.setdefault((item_op.path, created.resource_id), []).append((actor.name, created))
                continue
            for item in items:
                rid = extract_resource_id(item)
                if not rid:
                    continue
                found_items_here = True
                pool.record_container_id(col_op.path, actor.name, rid)
                if item_op is None:
                    unmatched_col_items.append((actor.name, actor.tenant, col_op.path, item))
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

        if not found_items_here and col_op.query_params:
            query_scoped_candidates.append(col_op)
            if saw_client_error:
                mandatory_scope_paths.add(col_norm)

    for (_op_path, _rid), entries in seen_by.items():
        pool.add(_pick_best_owner_entry(entries, identity_binder))

    if unmatched_col_items:
        _seed_composite_from_items(openapi=openapi, pool=pool, raw_items=unmatched_col_items)

    # 2. Multi-level BFS nested child harvesting (up to 3 hops) + stem-based 1-param collections
    seen_child_cols: set[tuple[str, str]] = set()
    frontier = list(pool.all_resources())
    for _depth in range(3):
        if not frontier or not client.budget.can_afford(2):
            break
        frontier = _harvest_nested_children(
            client=client,
            openapi=openapi,
            pool=pool,
            queries=q_carrier,
            parents=frontier,
            next_probe_id=next_probe_id,
            seen_child_cols=seen_child_cols,
        )
    if pool.stems() and client.budget.can_afford(2):
        stem_added = _harvest_param_collections_by_stem(
            client=client,
            openapi=openapi,
            pool=pool,
            queries=q_carrier,
            next_probe_id=next_probe_id,
        )
        if stem_added and client.budget.can_afford(2):
            _harvest_nested_children(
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
        _harvest_layered_response_dict(
            client=client,
            openapi=openapi,
            pool=pool,
            queries=q_carrier,
            next_probe_id=next_probe_id,
            priors=name_priors,
        )

    return pool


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
                            concrete_item = _fill_path(target_op.path, {param_name: sid})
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


def _try_create_seed(
    client: HTTPClient,
    openapi: OpenAPISpec,
    collection_path: str,
    item_op: Operation,
    owner: str,
    tenant: str | None,
    next_id: Any,
    query: dict[str, Any] | None = None,
) -> Resource | None:
    post_op = openapi.get("POST", collection_path) or openapi.get("PUT", collection_path)
    if post_op is None or not client.budget.can_afford(1):
        return None
    create_method = post_op.method.upper()
    seed = f"seed_{owner}"
    try:
        if "multipart/form-data" in post_op.request_media_type.lower():
            form_data, files = generate_multipart(post_op.request_schema, seed=seed)
            obs = client.send(
                Probe(
                    next_id("create"),
                    owner,
                    create_method,
                    collection_path,
                    query=dict(query or {}),
                    body=form_data or None,
                    files=files,
                    tag="acquisition_create",
                )
            )
        else:
            payload = generate_payload(post_op.request_schema, seed=seed, required_only=True)
            obs = client.send(
                Probe(
                    next_id("create"),
                    owner,
                    create_method,
                    collection_path,
                    query=dict(query or {}),
                    body=payload,
                    tag="acquisition_create",
                )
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
