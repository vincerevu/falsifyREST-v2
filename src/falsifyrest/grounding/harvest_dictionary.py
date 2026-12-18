"""Response-dictionary harvesting: fill path parameters from values seen in earlier responses."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.routes import (
    extract_items,
    extract_param_value,
    extract_resource_id,
    fill_path,
    find_item_operation,
)
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import NAMED_CONTAINER_PARAMS, NESTED_OWNER_KEYS
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Probe,
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec


def collect_response_dict(pool: SeedPool) -> dict[str, dict[str, list[str]]]:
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


def resolve_param_candidates(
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


def harvest_layered_response_dict(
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
        rdict = collect_response_dict(pool)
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
                    cands = resolve_param_candidates(pname, actor.name, rdict, pool)
                    if not cands:
                        ok = False
                        break
                    param_vals[pname] = cands[0]
                    if idx_p > 0 and param_vals[pname] == param_vals.get(op.path_params[idx_p - 1]) and len(cands) > 1:
                        param_vals[pname] = cands[1]
                if not ok:
                    continue
                concrete = fill_path(op.path, param_vals)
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
                        item_rid = extract_param_value(item, child_item_op.path_params[-1])
                        if not item_rid:
                            continue
                        pool.record_fk_id(item_rid, extract_resource_id(item) or item_rid)
                        pool.record_container_id(concrete, actor.name, item_rid)
                        item_fill = {**param_vals, child_item_op.path_params[-1]: item_rid}
                        c_item = fill_path(child_item_op.path, item_fill)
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


def harvest_param_collections_by_stem(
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
                concrete_col = fill_path(col_op.path, {pname: cid})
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
                    rid = extract_param_value(item, child_item_op.path_params[-1])
                    if not rid:
                        continue
                    pool.record_fk_id(rid, extract_resource_id(item) or rid)
                    pool.record_container_id(concrete_col, actor.name, rid)
                    concrete_item = fill_path(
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


def extract_named_param_value(item: dict[str, Any], param_name: str) -> str | None:
    """Resolve a named OpenAPI path parameter (e.g. owner, repo, org, username) from a JSON item."""
    low = param_name.lower()
    direct_keys: tuple[str, ...] = (param_name, low)
    if low in NESTED_OWNER_KEYS:
        nested = item.get("owner") or item.get("creator") or item.get("author")
        if isinstance(nested, dict):
            for nk in ("login", "username", "name", "slug", "id"):
                nv = nested.get(nk)
                if isinstance(nv, str) and nv.strip():
                    return nv.strip()
        elif isinstance(nested, str) and nested.strip():
            return nested.strip()
    if low in NAMED_CONTAINER_PARAMS:
        direct_keys = (param_name, low, "name", "username", "slug")
    elif low in ("username", "user"):
        direct_keys = (param_name, "username", "login")
    for k in direct_keys:
        v = item.get(k)
        if isinstance(v, str) and v.strip() and "/" not in v:
            return v.strip()
    return None


def seed_composite_from_items(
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
                val = extract_named_param_value(item, pname)
                if not val:
                    ok = False
                    break
                filled[pname] = val
            if not ok:
                continue
            concrete = fill_path(op.path, filled)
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
