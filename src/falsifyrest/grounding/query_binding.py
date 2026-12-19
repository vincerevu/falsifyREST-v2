"""Required query parameters: bind a value so a read that answered 400/422 for a missing parameter can succeed."""
from __future__ import annotations

import re
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import ValueIndex
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Operation, Probe
from falsifyrest.substrate.openapi import OpenAPISpec, deref

# Most distinct value combinations tried per operation.
MAX_TRIES_PER_OP = 4


def required_query_params(op: Operation) -> list[dict[str, Any]]:
    return [qp for qp in op.query_params if qp.get("required") is True]


def _typed_default(openapi: OpenAPISpec, qp: dict[str, Any]) -> str | None:
    """A value of the right type when the spec and the responses offer none."""
    raw_schema = qp.get("schema")
    schema = deref(openapi.raw, raw_schema) if isinstance(raw_schema, dict) else {}
    if not isinstance(schema, dict):
        return None
    kind = schema.get("type")
    if kind == "array" and isinstance(schema.get("items"), dict):
        kind = deref(openapi.raw, schema["items"]).get("type")
    if kind in ("integer", "number"):
        low = schema.get("minimum")
        return str(int(low)) if isinstance(low, (int, float)) and low >= 1 else "1"
    if kind == "boolean":
        return "true"
    if kind == "string":
        return "a"
    return None


def _values_for(
    openapi: OpenAPISpec, op: Operation, qp: dict[str, Any], index: ValueIndex, pool: SeedPool | None
) -> list[str]:
    """Candidate values of query parameter ``qp``: spec-declared, ids of seeds of the matching resource type,
    values seen in responses, then a typed default. With ``index.seed_binding`` the values observed on the target
    (seed ids, response values) come before the spec's examples, which may name objects the target never had."""
    name = str(qp["name"])
    declared = list(openapi.declared_param_values(op, "query").get(name, ()))
    observed: list[str] = []
    if pool is not None:
        for v in pool.ids_for_stem(name)[:2]:
            if v not in observed:
                observed.append(v)
    for v in index.candidates(name, limit=3):
        if v not in observed:
            observed.append(v)
    first, second = (observed, declared) if getattr(index, "seed_binding", False) else (declared, observed)
    vals: list[str] = []
    for v in (*first, *second):
        if v not in vals:
            vals.append(v)
    fallback = _typed_default(openapi, qp)
    if fallback is not None and fallback not in vals:
        vals.append(fallback)
    return vals[:4]


def _names_in_message(op: Operation, text: str, have: set[str]) -> list[dict[str, Any]]:
    """Declared query parameters that an error message names and the request did not carry."""
    low = (text or "").lower()
    out = []
    for qp in op.query_params:
        name = str(qp.get("name", ""))
        if name and name not in have and re.search(rf"(?<![a-z0-9_]){re.escape(name.lower())}(?![a-z0-9_])", low):
            out.append(qp)
    return out


def bind_required_query(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    op: Operation,
    concrete_path: str,
    actor: str,
    queries: QueryCarrier,
    index: ValueIndex,
    next_probe_id: Any,
    pool: SeedPool | None = None,
    error_text: str = "",
) -> bool:
    """Find and remember a query that makes ``GET concrete_path`` answer 2xx. Returns True when one worked.

    Starts from the spec's required parameters. When the 400/422 body names another declared parameter, it is added
    and the read retried. Bounded by ``MAX_TRIES_PER_OP`` requests. The working query is recorded for the operation
    (every actor), so the grids and later reads of it carry the same parameters; it is also kept in
    ``pool.bound_queries`` for the manifest."""
    params = {str(qp["name"]): qp for qp in required_query_params(op)}
    for qp in _names_in_message(op, error_text, set(params)):
        params[str(qp["name"])] = qp
    variant = 0
    seed_binding = bool(getattr(index, "seed_binding", False))
    tried: list[dict[str, Any]] = []
    for _ in range(MAX_TRIES_PER_OP):
        query: dict[str, Any] = {}
        for name, qp in params.items():
            vals = _values_for(openapi, op, qp, index, pool)
            if not vals:
                return False
            query[name] = vals[min(variant, len(vals) - 1)]
        if not query:
            return False
        if seed_binding:
            if query in tried:
                return False
            tried.append(dict(query))
        if not client.budget.can_afford(1):
            return False
        try:
            obs = client.send(Probe(next_probe_id("qbind"), actor, "GET", concrete_path, query=query, tag="acquisition"))
        except ProtectedOperationError:
            return False
        if obs.is_2xx and obs.is_json and not obs.is_html:
            queries.record(op.key, actor, query)
            for other in client.actors.values():
                if not other.anonymous and other.name != actor:
                    queries.record(op.key, other.name, query)
            if pool is not None:
                pool.bound_queries[op.key] = dict(query)
            return True
        if seed_binding and obs.status_code == 404:
            # The value names no object here (an example from the spec, another tenant's id): try the next one.
            variant += 1
            continue
        if obs.status_code in (401, 403, 404, 405) or (obs.status_code or 0) >= 500:
            return False
        named = _names_in_message(op, obs.body_text, set(params))
        if named:
            for qp in named:
                params[str(qp["name"])] = qp
        else:
            variant += 1
    return False
