"""Scope-widening boolean query flags as read channels (``grid.scope_flag_channels``).

Many reads return only the caller's own objects unless a boolean flag asks for more: objects shared with the
caller, a partner's objects, archived ones. A tester who reads such a listing without the flag sees nothing of the
owner's object even when it may see it, and a tester who reads it with the flag can reach objects that no other
route shows. Two uses, both generic (the flag is found from the spec, never by route or application):

1. ``scope_flag_channels``: every GET without path parameters that declares such a flag and whose recorded
   responses list seed objects of a type (by primary id) becomes a read channel of that type, with the flags set
   true. Passive: built from the request ledger, no requests are sent here.
2. ``scope_widening_params``: the listing-omission check of the grid re-reads an omitting listing with the flags set
   true before it counts the omission as an exclusion (``grid/cell_read.py``).

The vocabulary lives in ``priors/vocabulary.py`` (``SCOPE_WIDENING_WORDS``, ``SCOPE_FLAG_STATE_PREFIXES``,
``SCOPE_WIDENING_DESCRIPTION_RE``).
"""
from __future__ import annotations

import re
from typing import Any

from falsifyrest.grid.axes import DECLARED_CHANNEL_PREFIX
from falsifyrest.grounding.channel_discovery import ScopedDeclaredChannel
from falsifyrest.grounding.routes import extract_items, extract_resource_id
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import name_tokens
from falsifyrest.priors.vocabulary import (
    SCOPE_FLAG_STATE_PREFIXES,
    SCOPE_WIDENING_DESCRIPTION_RE,
    SCOPE_WIDENING_WORDS,
)
from falsifyrest.substrate.models import Observation, Operation
from falsifyrest.substrate.openapi import OpenAPISpec, deref

MAX_SCOPE_CHANNELS = 12
MAX_SCOPE_CHANNELS_PER_TYPE = 2


def _is_boolean(openapi: OpenAPISpec | None, qp: dict[str, Any]) -> bool:
    schema = qp.get("schema")
    if isinstance(schema, dict) and openapi is not None:
        schema = deref(openapi.raw, schema)
    source = schema if isinstance(schema, dict) else qp
    return str(source.get("type", "")).lower() == "boolean"


def is_scope_widening_flag(name: str, description: str = "") -> bool:
    """True for a flag name or description in the scope vocabulary, unless the name is a state predicate."""
    words = name_tokens(name)
    if not words or words[0] in SCOPE_FLAG_STATE_PREFIXES:
        return False
    return bool(set(words) & SCOPE_WIDENING_WORDS) or bool(SCOPE_WIDENING_DESCRIPTION_RE.search(description or ""))


def scope_widening_params(openapi: OpenAPISpec | None, op: Operation | None) -> list[str]:
    """Names of the boolean query flags of GET ``op`` that widen the set it returns (spec order)."""
    if op is None or op.method.upper() != "GET":
        return []
    out: list[str] = []
    for qp in op.query_params:
        if not isinstance(qp, dict):
            continue
        name = str(qp.get("name", ""))
        schema = qp.get("schema") if isinstance(qp.get("schema"), dict) else {}
        desc = " ".join(str(x) for x in (qp.get("description"), schema.get("description")) if x)
        if name and name not in out and _is_boolean(openapi, qp) and is_scope_widening_flag(name, desc):
            out.append(name)
    return out


def _listed_ids(body_json: Any) -> set[str]:
    """Identifiers of the items a listing returns (top-level items only, not the objects nested in them)."""
    return {rid for rid in (extract_resource_id(item) for item in extract_items(body_json)) if rid}


def _channel_name(path: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_") or "root"
    return f"{DECLARED_CHANNEL_PREFIX}SCOPE_{slug}"


def scope_flag_channels(
    ledger: list[Observation],
    pool: SeedPool,
    openapi: OpenAPISpec,
    *,
    max_channels: int = MAX_SCOPE_CHANNELS,
    max_per_type: int = MAX_SCOPE_CHANNELS_PER_TYPE,
) -> list[ScopedDeclaredChannel]:
    """One channel per GET with scope flags whose recorded 2xx responses listed seed objects of a type.

    The channel reads the route with every scope flag set true and is scoped to the types it was seen to list.
    Routes with a required query parameter are skipped (the channel query replaces the carried one)."""
    type_of: dict[str, set[str]] = {}
    for res in pool.all_resources():
        type_of.setdefault(str(res.resource_id), set()).add(res.operation_path)
    flagged: dict[str, tuple[Operation, list[str]]] = {}
    for op in openapi.operations_by_method("GET"):
        if op.path_params or any(isinstance(qp, dict) and qp.get("required") is True for qp in op.query_params):
            continue
        flags = scope_widening_params(openapi, op)
        if flags:
            flagged[op.path] = (op, flags)
    if not flagged:
        return []
    carried: dict[str, set[str]] = {}
    for obs in ledger:
        if obs.probe.method != "GET" or not obs.is_2xx or not obs.is_json or obs.is_html:
            continue
        op = openapi.match_path("GET", obs.probe.path)
        if op is None or op.path not in flagged:
            continue
        for rid in _listed_ids(obs.body_json):
            for tpl in type_of.get(rid, ()):
                carried.setdefault(op.path, set()).add(tpl)
    out: list[ScopedDeclaredChannel] = []
    per_type: dict[str, int] = {}
    for path in sorted(carried):
        _op, flags = flagged[path]
        types = sorted(t for t in carried[path] if per_type.get(t, 0) < max_per_type)
        if not types or len(out) >= max_channels:
            continue
        for t in types:
            per_type[t] = per_type.get(t, 0) + 1
        out.append(
            ScopedDeclaredChannel(_channel_name(path), path, {f: "true" for f in flags}, frozenset(types))
        )
    return out
