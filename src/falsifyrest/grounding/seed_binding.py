"""Parameter binding from seed objects and observed values (``grid.seed_value_binding``).

Four generic rules close the gaps where an operation was never sent because a parameter had no value:

1. Capability-token query parameters. A GET without path parameters whose query parameter is named like a
   capability token (last name word in ``CAPABILITY_PARAM_WORDS``: ``key``, ``shareKey``, ``token``) and whose exact
   name is a string field of a seeded object type is a read channel of that type: the parameter is filled per object
   from the object's own field (``capability_query_channels``). Passive: no requests are sent here.
2. Qualified identifiers. A parameter named ``<qualifier><Noun><IdWord>`` (``sharedViewUuid``) also takes the
   values seen under ``<noun>_<idword>`` (the ``uuid`` of objects listed under ``views``)
   (``value_index.qualified_index_keys``).
3. Orphan routes. A write route whose only path parameter carries the same specific name as the identifier of a
   seeded item route (``{fooId}``) but sits outside that route's path chain, and whose own path offers no listing
   for it, is measured as a sub-action of that type (``find_orphan_param_actions``).
4. Required query parameters prefer values observed on the target (seed ids, response values) over spec examples,
   and a 404 for one candidate moves on to the next (``grounding/query_binding.py``).
"""
from __future__ import annotations

from typing import Any

from falsifyrest.grid.axes import DECLARED_CHANNEL_PREFIX
from falsifyrest.grounding.channel_discovery import ScopedDeclaredChannel
from falsifyrest.grounding.routes import match_normalized_prefix
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import name_tokens
from falsifyrest.priors.lifecycle import SHARE_GRANTEE_FIELD_WORDS, SHARE_ROUTE_WORDS
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import (
    CAPABILITY_PARAM_WORDS,
    CREDENTIAL_FLOW_PATH_RE,
    GENERIC_ID_PARAM_NAMES,
)
from falsifyrest.substrate.models import Operation, unwrap_object
from falsifyrest.substrate.openapi import OpenAPISpec

FIELD_TOKEN_PREFIX = "{field:"
MAX_CAPABILITY_CHANNELS = 8
ORPHAN_METHODS: tuple[str, ...] = ("POST", "PUT", "PATCH")


def field_token(field_name: str) -> str:
    """A declared-channel query value filled per object from its field ``field_name`` (``grid/cell_read.py``)."""
    return f"{FIELD_TOKEN_PREFIX}{field_name}}}"


def field_token_name(value: Any) -> str | None:
    """The field a declared-channel query value names, None for a static value."""
    if isinstance(value, str) and value.startswith(FIELD_TOKEN_PREFIX) and value.endswith("}"):
        return value[len(FIELD_TOKEN_PREFIX):-1] or None
    return None


def is_capability_param(name: str) -> bool:
    words = name_tokens(name)
    return bool(words) and words[-1] in CAPABILITY_PARAM_WORDS


def _string_fields(body: Any) -> dict[str, str]:
    obj = unwrap_object(body) if isinstance(body, dict) else None
    return {str(k): v for k, v in (obj or {}).items() if isinstance(v, str) and v.strip()}


def capability_query_channels(
    openapi: OpenAPISpec, pool: SeedPool, *, max_channels: int = MAX_CAPABILITY_CHANNELS
) -> list[ScopedDeclaredChannel]:
    """Read channels ``GET <route>?<param>={field:<param>}`` for each seeded type whose objects carry ``param``."""
    fields_by_type: dict[str, set[str]] = {}
    for res in pool.all_resources():
        fields_by_type.setdefault(res.operation_path, set()).update(_string_fields(res.body))
    out: list[ScopedDeclaredChannel] = []
    for op in openapi.operations_by_method("GET"):
        if op.path_params or CREDENTIAL_FLOW_PATH_RE.search(op.path):
            continue
        if any(isinstance(qp, dict) and qp.get("required") is True for qp in op.query_params):
            continue  # the channel query replaces the carried one, so a required parameter would be missing
        for qp in op.query_params:
            name = str(qp.get("name", "")) if isinstance(qp, dict) else ""
            if not name or not is_capability_param(name):
                continue
            types = sorted(
                t for t, fields in fields_by_type.items()
                if name in fields and op.path.rstrip("/") not in (t.rstrip("/"), t.rsplit("/", 1)[0].rstrip("/"))
            )
            if not types or len(out) >= max_channels:
                continue
            slug = "_".join(name_tokens(op.path)) or "root"
            out.append(
                ScopedDeclaredChannel(
                    f"{DECLARED_CHANNEL_PREFIX}CAP_{slug}__{name}", op.path, {name: field_token(name)}, frozenset(types)
                )
            )
    return out


def _has_listing_for(openapi: OpenAPISpec, op: Operation, param: str) -> bool:
    """Whether the route's own path chain lists or reads the parameter (``/x`` or ``/x/{param}`` has a GET)."""
    segs = [s for s in op.path.strip("/").split("/") if s]
    try:
        idx = segs.index(f"{{{param}}}")
    except ValueError:
        return True
    head = "/" + "/".join(segs[:idx])
    item = "/" + "/".join(segs[: idx + 1])
    return openapi.match_path("GET", head) is not None or openapi.match_path("GET", item) is not None


def find_orphan_param_actions(
    openapi: OpenAPISpec, item_template: str, priors: NamePriors | None = None
) -> list[Operation]:
    """Write routes whose only path parameter is this item route's identifier, outside its path chain.

    ``POST /jobs/{fooId}`` next to ``GET /meta/foos/{fooId}``: the name ``fooId`` names one type, and nothing on the
    ``/jobs`` chain lists it. Generic identifier names (``id``, ``uuid``) never qualify, nor do routes of an
    authentication flow, self-identity routes or routes under the item route itself (those are sub-actions)."""
    name_priors = priors or NamePriors(enabled=True)
    segs = [s for s in item_template.strip("/").split("/") if s]
    if not segs or not (segs[-1].startswith("{") and segs[-1].endswith("}")):
        return []
    param = segs[-1][1:-1]
    if param.lower() in GENERIC_ID_PARAM_NAMES or param.lower().replace("_", "") in GENERIC_ID_PARAM_NAMES:
        return []
    out: list[Operation] = []
    for method in ORPHAN_METHODS:
        for op in openapi.operations_by_method(method):
            if tuple(op.path_params) != (param,) or match_normalized_prefix(op.path, item_template) is not None:
                continue
            if op.path.rstrip("/") == item_template.rstrip("/"):
                continue
            if CREDENTIAL_FLOW_PATH_RE.search(op.path) or name_priors.is_self_identity_path(op.path):
                continue
            if _has_listing_for(openapi, op, param):
                continue
            out.append(op)
    return out


def is_grant_action(op: Operation) -> bool:
    """A sub-action that grants another principal access to its parent: a share-route word in the path
    (``SHARE_ROUTE_WORDS``: ``members``, ``invite``, ``share``) or a grantee field in the request body
    (``SHARE_GRANTEE_FIELD_WORDS``: ``email``, ``userId``, ``member``)."""
    path_words = {w for seg in op.path.split("/") if seg and not seg.startswith("{") for w in name_tokens(seg)}
    if path_words & SHARE_ROUTE_WORDS:
        return True
    schema = op.request_schema if isinstance(op.request_schema, dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    field_words = {w for name in props for w in name_tokens(str(name))}
    return bool(field_words & set(SHARE_GRANTEE_FIELD_WORDS))
