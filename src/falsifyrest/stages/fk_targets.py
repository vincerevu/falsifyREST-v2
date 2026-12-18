"""Deep foreign-key injection targets beyond top-level reference fields.

A reference inside a nested object or a list of objects (``{"member": {"user_id": ...}}``,
``{"entries": [{"item_id": ...}]}``), and a file-path-like text field set to the path another owner's record
stores. Each target says where the value goes in the create body and how to find it in the created record.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from falsifyrest.engine.fixture_payloads import is_fk_field
from falsifyrest.priors.vocabulary import FILE_PATH_FIELD_TOKENS
from falsifyrest.substrate.models import Operation, Resource, unwrap_object
from falsifyrest.substrate.openapi import generate_payload


def is_file_path_field(name: str) -> bool:
    """The field's last word names a stored file (``file_path``, ``imagePath``, ``avatar``), not ``profile``."""
    tokens = [t for t in re.split(r"_|-|(?<=[a-z0-9])(?=[A-Z])", name) if t]
    return bool(tokens) and tokens[-1].lower() in FILE_PATH_FIELD_TOKENS


# A stored path: a slash-separated location ending in a file name with an extension (not a web URL).
PATH_VALUE_RE = re.compile(r"^(?!https?:)(/?[\w.-]+/)+[\w.-]+\.[A-Za-z0-9]{1,5}$")


@dataclass(frozen=True)
class FkTarget:
    """Where an injected reference goes: ``path`` from the body root (``"[]"`` for a list element)."""

    label: str
    path: tuple[str, ...]
    leaf_schema: dict[str, Any] | None


def _props(schema: Any) -> dict[str, Any]:
    props = schema.get("properties") if isinstance(schema, dict) else None
    return props if isinstance(props, dict) else {}


def nested_fk_targets(op: Operation, producers: dict[tuple[str, str], Any], known_stems: set[str]) -> list[FkTarget]:
    """Reference fields one level down: inside an object property or the objects of an array property."""
    out: list[FkTarget] = []
    for name, prop in _props(op.request_schema).items():
        if not isinstance(prop, dict) or prop.get("readOnly"):
            continue
        listy = str(prop.get("type", "")).lower() == "array"
        container = prop.get("items") if listy else prop
        for sub, sp in _props(container).items():
            if not isinstance(sp, dict) or sp.get("readOnly"):
                continue
            if (op.key, sub) in producers or is_fk_field(sub, sp, known_stems):
                path = (name, "[]", sub) if listy else (name, sub)
                out.append(FkTarget(f"{name}{'[]' if listy else ''}.{sub}", path, sp))
    return out


def file_path_targets(op: Operation, seeds: list[Resource], *, limit: int = 3) -> list[tuple[FkTarget, Resource, str]]:
    """Text fields named like a stored file, each with up to ``limit`` seeds (distinct owners) whose body holds a
    path-shaped value under the same field name."""
    out: list[tuple[FkTarget, Resource, str]] = []
    for name, prop in _props(op.request_schema).items():
        if not isinstance(prop, dict) or prop.get("readOnly") or not is_file_path_field(name):
            continue
        if str(prop.get("type", "string")).lower() != "string" or str(prop.get("format", "")).lower() in (
            "binary", "byte", "uri", "url"
        ):
            continue
        owners: set[str] = set()
        for res in seeds:
            body = unwrap_object(res.body)
            val = body.get(name) if isinstance(body, dict) else None
            if isinstance(val, str) and PATH_VALUE_RE.match(val) and res.owner not in owners:
                owners.add(res.owner)
                out.append((FkTarget(name, (name,), prop), res, val))
                if len(owners) >= limit:
                    break
    return out


def nested_override(op: Operation, target: FkTarget, value: Any, seed: str) -> Any:
    """The value of the top-level key for a nested target: the container with its other required fields generated
    and the leaf set to ``value`` (a one-element list for an array property)."""
    if len(target.path) == 1:
        return value
    prop = _props(op.request_schema).get(target.path[0]) or {}
    listy = target.path[1] == "[]"
    container_schema = prop.get("items") if listy else prop
    leaf = target.path[-1]
    inner = generate_payload(container_schema, overrides={leaf: value}, seed=seed, required_only=True)
    inner = dict(inner) if isinstance(inner, dict) else {}
    inner[leaf] = value
    return [inner] if listy else inner


def set_leaf(container: Any, target: FkTarget, value: Any) -> Any:
    """``container`` (the top-level value) with the target's leaf set to ``value`` again after reference filling."""
    if len(target.path) == 1:
        return value
    leaf = target.path[-1]
    if target.path[1] == "[]":
        items = container if isinstance(container, list) and container else [{}]
        first = dict(items[0]) if isinstance(items[0], dict) else {}
        first[leaf] = value
        return [first, *items[1:]]
    out = dict(container) if isinstance(container, dict) else {}
    out[leaf] = value
    return out
