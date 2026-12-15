"""Route arithmetic over the OpenAPI spec: collection to item, nested children, item actions and associations."""
from __future__ import annotations

from typing import Any

from falsifyrest.priors.naming import ID_FIELD_NAMES, NamePriors
from falsifyrest.substrate.models import (
    OBJECT_WRAPPER_KEYS,
    Operation,
    extract_collection_list,
)
from falsifyrest.substrate.openapi import OpenAPISpec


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
    # Same names in another letter case (``Id``, ``ID``, ``UUID``), only when no lower-case key exists.
    folded = {k.lower(): v for k, v in item.items() if isinstance(k, str) and k != k.lower()}
    for key in ID_FIELD_NAMES:
        val = folded.get(key)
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
    return _find_keyed_item_operation(openapi, base)


def find_listing_alias_item_operation(openapi: OpenAPISpec, collection_path: str) -> Operation | None:
    """``GET <base>/{id}`` for a listing named ``<base>/<word>`` (``/tasks/all``) when ``<base>`` lists nothing itself.

    A word route under a real ``GET <base>`` listing is a sub-endpoint (``/items/export``) and is not paired."""
    parts = collection_path.rstrip("/").rsplit("/", 1)
    if len(parts) != 2 or not parts[0] or parts[1].startswith("{"):
        return None
    base = parts[0]
    if openapi.get("GET", base) is not None or openapi.get("GET", base + "/") is not None:
        return None
    for op in openapi.operations_by_method("GET"):
        tail = op.path.rstrip("/")[len(base) + 1 :] if op.path.startswith(base + "/") else ""
        if tail.startswith("{") and tail.endswith("}") and "/" not in tail and len(op.path_params) == base.count("{") + 1:
            return op
    return None


def _find_keyed_item_operation(openapi: OpenAPISpec, base: str) -> Operation | None:
    """``GET <base>/<word>/{param}`` as the item route when no ``<base>/{param}`` exists (``/widgets/id/{id}``).

    Taken when exactly one such route has an identifier word (``id``, ``uuid``, ``key``, ``slug``)."""
    keyed: list[tuple[str, Operation]] = []
    for op in openapi.operations_by_method("GET"):
        parts = op.path.rstrip("/")[len(base) + 1 :].split("/") if op.path.startswith(base + "/") else []
        is_keyed = len(parts) == 2 and not parts[0].startswith("{") and parts[1].startswith("{") and parts[1].endswith("}")
        if is_keyed and len(op.path_params) == base.count("{") + 1:
            keyed.append((parts[0].lower(), op))
    # Only an identifier word keys an item route; /evaluations/feedback/{id} is another collection's item.
    by_key = [op for word, op in keyed if word in ID_FIELD_NAMES]
    return by_key[0] if len(by_key) == 1 else None


def normalize_template_params(template: str) -> str:
    """Normalize ``{param_name}`` placeholders to ``{*}`` for alias-agnostic prefix matching."""
    return "/".join(
        "{*}" if seg.startswith("{") and seg.endswith("}") else seg
        for seg in template.strip("/").split("/")
        if seg
    )


def match_normalized_prefix(op_path: str, parent_item_template: str) -> str | None:
    """Return the remaining suffix after ``parent_item_template`` (matching param positions regardless of alias)."""
    parent_norm = normalize_template_params(parent_item_template)
    op_norm = normalize_template_params(op_path)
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
        tail = match_normalized_prefix(op.path, parent_item_template)
        if tail and "/" not in tail and not tail.startswith("{"):
            results.append(op)
    return results


def find_item_post_actions(
    openapi: OpenAPISpec,
    item_template: str,
    priors: NamePriors | None = None,
    methods: tuple[str, ...] = ("POST", "DELETE", "PATCH", "PUT"),
) -> list[Operation]:
    """Find ``POST|DELETE|PATCH|PUT <item_template>/<subaction>`` operations (excluding membership grant routes)."""
    name_priors = priors or NamePriors(enabled=True)
    actions: list[Operation] = []
    for method in methods:
        for op in openapi.operations_by_method(method):
            tail = match_normalized_prefix(op.path, item_template)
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
        tail = match_normalized_prefix(op.path, item_template)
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
            tail = match_normalized_prefix(op.path, parent_item_template)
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


def fill_path(template: str, params: dict[str, str]) -> str:
    result = template
    for k, v in params.items():
        result = result.replace(f"{{{k}}}", v)
    return result
