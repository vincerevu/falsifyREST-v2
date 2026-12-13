"""Seed acquisition from a recorded traffic trace."""
from __future__ import annotations

import json
from pathlib import Path

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.routes import extract_items, extract_resource_id, fill_path, find_item_operation
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.models import (
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec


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
                item_path = fill_path(item_op.path, filled)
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
