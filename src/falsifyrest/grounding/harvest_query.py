"""Harvesting of collections that need a scoping query parameter."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.fixture_payloads import id_shaped
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.harvest_nested import (
    extract_producer_field,
    harvest_nested_children,
    is_direct_user_filter_param,
    propagate_scope_query,
)
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.routes import extract_items, extract_resource_id, fill_path, find_item_operation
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


def _schema_type(param: dict[str, Any]) -> str:
    schema = param.get("schema")
    source = schema if isinstance(schema, dict) else param
    return str(source.get("type", "")).lower()


def query_param_schema(op: Operation, name: str) -> dict[str, Any] | None:
    """The declared schema of query parameter ``name`` of ``op`` (None when undeclared)."""
    for qp in op.query_params:
        if isinstance(qp, dict) and qp.get("name") == name:
            schema = qp.get("schema")
            return schema if isinstance(schema, dict) else {k: v for k, v in qp.items() if k in ("type", "format")}
    return None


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
    reference_ids: bool = False,
) -> int:
    """Harvest 0-param GET collections that require a container/scope query parameter.

    Resolves candidate query parameter values from ``seed_pool`` via either explicit
    ``param_producers`` (e.g. validated LLM graph edges) or deterministic stem matching.
    Returns the number of newly added resources. With ``reference_ids`` (deep grounding) a record addressed by a
    slug is sent by its id, and a value that is not id-shaped for the parameter's schema is not sent at all.
    """
    name_priors = priors or NamePriors(enabled=True)
    self_path = identity_binder.endpoint.path if identity_binder and identity_binder.endpoint else None
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    mandatory_paths = mandatory_scope_paths or set()

    # Build lookup from (consumer_op_key, param_name) -> [producer_paths]
    explicit_producers: dict[tuple[str, str], list[str]] = {}
    for edge in param_producers or ():
        pin = extract_producer_field(edge, "param_in").lower() or "query"
        if pin != "query":
            continue
        cop = extract_producer_field(edge, "consumer_op")
        pname = extract_producer_field(edge, "param_name")
        ppath = extract_producer_field(edge, "producer_path")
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
            # A flag never carries an object id (a boolean flag given a uuid is a 400).
            if name and name not in qp_names and _schema_type(qp) != "boolean":
                qp_names.append(name)
        for (cop, pname) in explicit_producers:
            if cop == col_op.key and pname not in qp_names:
                qp_names.append(pname)

        mandatory_scope = col_op.path.rstrip("/") in mandatory_paths
        for qp_name in qp_names:
            explicit_paths = explicit_producers.get((col_op.key, qp_name), [])
            if not explicit_paths and is_direct_user_filter_param(qp_name):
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
                if reference_ids:
                    qp_schema = query_param_schema(col_op, qp_name)
                    cids = list(dict.fromkeys(
                        ref for ref in (seed_pool.reference_id(c) for c in cids) if id_shaped(ref, qp_schema)
                    ))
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
                    propagate_scope_query(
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
                        created = try_create_seed(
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
                        item_path = fill_path(item_op.path, {item_op.path_params[-1]: rid_opt})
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
        chosen = pick_best_owner_entry(entries, identity_binder)
        seed_pool.add(chosen)
        newly_added.append(chosen)

    if newly_added:
        harvest_nested_children(
            client=client,
            openapi=openapi,
            pool=seed_pool,
            queries=queries,
            parents=newly_added,
            next_probe_id=next_probe_id,
        )
    return len(seed_pool) - before_count
