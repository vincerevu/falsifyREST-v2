"""Route arithmetic over the OpenAPI spec: collection to item, nested children, item actions and associations."""
from __future__ import annotations

import re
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


# Top-level keys of an envelope or a status document, never entries of a map keyed by name.
_NON_MAP_KEYS = frozenset(
    {"total", "count", "page", "pages", "limit", "offset", "next", "previous", "prev", "size", "status", "success",
     "error", "errors", "message", "detail", "meta", "links", "_links", "paging", "pagination", "version",
     "name", "description", "title", "type", "email", "username", "created_at", "updated_at", "creation_time",
     "update_time"}
)
_MAX_KEYED_ITEMS = 12


def extract_keyed_items(body_json: Any) -> list[dict[str, Any]]:
    """Entries of an object keyed by name (``{"public": "true", "auto_scan": "false"}``) as item dicts.

    Some listings are maps rather than arrays: each key names one record and the value is the record or one setting.
    Every entry becomes ``{"name": key, ...value}`` (a scalar value is kept as ``value``), so the key can fill a path
    parameter of the child route. Anything that already is an array envelope, a status document or a record with
    identifier fields yields nothing.
    """
    if not isinstance(body_json, dict) or not body_json or extract_collection_list(body_json) is not None:
        return []
    if extract_resource_id(body_json) is not None:
        return []
    keys = [k for k in body_json if isinstance(k, str)]
    if not keys or len(keys) != len(body_json) or any(k.lower() in _NON_MAP_KEYS for k in keys):
        return []
    values = list(body_json.values())
    if not all(isinstance(v, (dict, str, int, float, bool)) or v is None for v in values):
        return []
    items: list[dict[str, Any]] = []
    for key, value in list(body_json.items())[:_MAX_KEYED_ITEMS]:
        if not key.strip() or "/" in key or len(key) > 120:
            continue
        if isinstance(value, dict):
            items.append({"name": key, **{k: v for k, v in value.items() if k != "name"}})
        else:
            items.append({"name": key, "value": value})
    return items


def extract_listing_items(body_json: Any) -> list[dict[str, Any]]:
    """Items of a listing: an array or envelope, else the entries of a map keyed by name."""
    return extract_items(body_json) or extract_keyed_items(body_json)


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
    return link_identifier(item)


def href_path(href: Any, base_prefix: str = "") -> str | None:
    """The request path of a link target (absolute URL or path), without query, fragment or the API base prefix."""
    if isinstance(href, dict):
        href = href.get("href")
    if not isinstance(href, str) or not href.strip():
        return None
    path = re.sub(r"^[a-z][a-z0-9+.-]*://[^/]+", "", href.strip(), flags=re.I).split("#", 1)[0].split("?", 1)[0]
    prefix = base_prefix.rstrip("/")
    if prefix and path.startswith(prefix + "/"):
        path = path[len(prefix) :]
    return path if path.startswith("/") else None


def link_identifier(item: Any, base_prefix: str = "") -> str | None:
    """Identifier of a HAL-style record that carries none: the last segment of its ``_links.self.href``."""
    if not isinstance(item, dict):
        return None
    for key in ("_links", "links"):
        links = item.get(key)
        if isinstance(links, dict):
            path = href_path(links.get("self"), base_prefix)
            if path:
                last = path.rstrip("/").rsplit("/", 1)[-1]
                if last and not last.startswith("{"):
                    return last
    return None


def location_identifier(headers: dict[str, str] | None, base_prefix: str = "") -> str | None:
    """Identifier of a just-created record from the response ``Location`` header (its last path segment)."""
    if not headers:
        return None
    loc = next((v for k, v in headers.items() if k.lower() == "location"), None)
    path = href_path(loc, base_prefix)
    if not path:
        return None
    last = path.rstrip("/").rsplit("/", 1)[-1]
    return last or None


_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
_ID_WORDS = frozenset({"id", "uuid", "guid", "pk"})
_NAME_WORDS = frozenset({"name", "slug", "key", "digest", "reference", "ref", "code", "login", "username", "handle"})
_JOIN_WORDS = frozenset({"or", "and"})


def param_tokens(param_name: str) -> list[str]:
    """Lower-case word tokens of a parameter name (``projectNameOrId`` -> project, name, or, id)."""
    return [t.lower() for t in _TOKEN_SPLIT_RE.split(param_name) if t]


def _scalar(item: dict[str, Any], key: str) -> str | None:
    val = item.get(key)
    if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
        return str(val).strip()
    return None


def _clean_value(value: str | None, strip_prefixes: tuple[str, ...]) -> str | None:
    """A value usable as one path segment; a ``<parent>/<name>`` value loses its parent prefix."""
    if not value:
        return None
    for prefix in strip_prefixes:
        if prefix and value.startswith(prefix + "/"):
            value = value[len(prefix) + 1 :]
            break
    if not value or "/" in value or len(value) > 200:
        return None
    return value


def extract_param_value(
    item: Any, param_name: str | None, *, strip_prefixes: tuple[str, ...] = ()
) -> str | None:
    """The value of a listing item that fills path parameter ``param_name``.

    ``{id}``-like parameters take the item identifier (``extract_resource_id``, then ``<entity>_id``). Name-keyed
    parameters (``*_name``, ``name``, ``slug``, ``key``, ``digest``, ``reference``) take the field of that kind
    (``<entity>_name``/``name``, ``slug``, ``digest`` ...), and ``*_name_or_id`` prefers the name because sibling
    routes under the same parent are keyed by name. Other parameters fall back to the identifier.
    """
    if not isinstance(item, dict):
        return None
    if not param_name:
        return extract_resource_id(item)
    tokens = param_tokens(param_name)
    kinds = [t for t in tokens if t in _ID_WORDS | _NAME_WORDS]
    entity = "_".join(t for t in tokens if t not in _ID_WORDS | _NAME_WORDS | _JOIN_WORDS)
    candidates: list[str | None] = []
    ent_keys = (f"{entity}_id", f"{entity}id", f"{entity}_uuid") if entity else ()
    if not kinds or all(k in _ID_WORDS for k in kinds):
        candidates.append(extract_resource_id(item))
        candidates.extend(_scalar(item, k) for k in ent_keys)
    else:
        for kind in kinds:
            if kind in _ID_WORDS:
                candidates.append(extract_resource_id(item))
                candidates.extend(_scalar(item, k) for k in ent_keys)
                continue
            keys: list[str] = [param_name, f"{entity}_{kind}" if entity else kind, kind]
            if kind == "reference" or kind == "ref":
                keys.append("digest")
            if kind in ("key", "slug", "name"):
                keys.append("name" if kind != "name" else "slug")
            candidates.extend(_scalar(item, k) for k in keys)
    for cand in candidates:
        value = _clean_value(cand, strip_prefixes)
        if value:
            return value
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
        if tail and _is_static_tail(tail):
            results.append(op)
    return results


def _is_static_tail(tail: str) -> bool:
    """One or more literal segments (``stats``, ``preheat/policies``), no path parameter."""
    parts = [p for p in tail.split("/") if p]
    return bool(parts) and len(parts) <= 3 and not any(p.startswith("{") for p in parts)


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
    *,
    include_collections: bool = False,
) -> list[Operation]:
    """Find static read sub-routes ``GET <item_template>/<subpath>`` that do not have their own item route.

    With ``include_collections`` the child collections that do have an item route (``.../members`` next to
    ``.../members/{id}``) are returned too: the nested harvest reads them for ids, but nothing else measures the
    listing route itself."""
    name_priors = priors or NamePriors(enabled=True)
    results: list[Operation] = []
    for op in openapi.operations_by_method("GET"):
        tail = match_normalized_prefix(op.path, item_template)
        if not tail or not _is_static_tail(tail):
            continue
        if name_priors.is_self_identity_path(op.path):
            continue
        # Only include leaf sub-GETs (collections with their own /{id} are already harvested as child collections)
        if not include_collections and find_item_operation(openapi, op.path) is not None:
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
