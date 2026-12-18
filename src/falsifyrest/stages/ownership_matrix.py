"""Ownership matrix: which principal owns an object of which resource type, and which cells could be filled.

Authorization tests compare what one principal can do to an object another principal owns. That needs, for each
principal, objects it owns at every level of the resource tree. This module is the pure part (no requests):

* ``build_producer_graph`` reads the spec: a *resource type* is a ``GET`` item template (``/a/{x}/b/{y}``); it is
  *creatable* when a collection create route produces it, and its *parent* is the item template its collection
  hangs under (``/a/{x}``).
* ``compute_matrix`` counts, per (principal, type), the seeds that principal owns and the ones it only sees.

A cell is *creatable* when the principal is authenticated and the type is creatable and safe to create. The
fill ratio ``owned / creatable`` is the coverage metric.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from falsifyrest.engine.create_route import resolve_create_op
from falsifyrest.grounding.routes import find_item_operation
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.priors.vocabulary import AUTH_FLOW_PATH_RE, PRINCIPAL_PARAM_STEMS, PRINCIPAL_PATH_STEMS
from falsifyrest.substrate.openapi import OpenAPISpec


def _is_param(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}")


@dataclass(frozen=True)
class ResourceType:
    """One kind of object in the resource tree."""

    template: str  # GET item template, e.g. /projects/{id}/robots/{rid}
    collection: str  # collection template the create route hangs under
    create_method: str
    create_path: str
    parent: str | None  # item template of the enclosing object, None for a root type
    depth: int  # number of path parameters
    creatable: bool = True
    skip_reason: str = ""


def _skip_reason(openapi: OpenAPISpec, priors: NamePriors, protected: Iterable[str], method: str, path: str,
                 collection: str) -> str:
    segs = [s for s in collection.strip("/").split("/") if s and not _is_param(s)]
    last_stem = normalize_stem(segs[-1]) if segs else ""
    if is_protected_operation(method, path, explicit_protected=protected):
        return "protected"
    if AUTH_FLOW_PATH_RE.search(path):
        return "auth_flow"
    if priors.is_self_identity_path(path):
        return "self_identity"
    if priors.is_membership_path(path):
        return "membership"
    if last_stem in PRINCIPAL_PATH_STEMS or last_stem in PRINCIPAL_PARAM_STEMS:
        return "principal"
    return ""


def build_producer_graph(
    openapi: OpenAPISpec, priors: NamePriors, protected: Iterable[str] = ()
) -> dict[str, ResourceType]:
    """Resource types keyed by item template, with their create route and parent type, from the spec alone."""
    protected = tuple(protected)
    types: dict[str, ResourceType] = {}
    for op in openapi.operations_by_method("GET"):
        segs = [s for s in op.path.strip("/").split("/") if s]
        if not segs or not _is_param(segs[-1]) or priors.is_self_identity_path(op.path):
            continue
        collection = "/" + "/".join(segs[:-1])
        item_op = find_item_operation(openapi, collection) if segs[:-1] else None
        if item_op is None or item_op.path != op.path:
            continue
        resolved = resolve_create_op(openapi, collection)
        if resolved is None:
            continue
        create_op, _concrete, _item_base = resolved
        param_idx = [i for i, s in enumerate(segs) if _is_param(s)]
        parent = None
        reason = _skip_reason(openapi, priors, protected, create_op.method, create_op.path, collection)
        if len(param_idx) >= 2:
            parent_tpl = "/" + "/".join(segs[: param_idx[-2] + 1])
            if openapi.get("GET", parent_tpl) is None:
                reason = reason or "parent_unreadable"
            else:
                parent = parent_tpl
        types[op.path] = ResourceType(
            template=op.path,
            collection=collection,
            create_method=create_op.method,
            create_path=create_op.path,
            parent=parent,
            depth=len(param_idx),
            creatable=not reason,
            skip_reason=reason,
        )
    # A type whose parent chain contains a type that cannot be made cannot be made either.
    changed = True
    while changed:
        changed = False
        for t in list(types.values()):
            if t.creatable and t.parent is not None:
                p = types.get(t.parent)
                if p is None or not p.creatable:
                    types[t.template] = replace(t, creatable=False, skip_reason="parent_not_creatable")
                    changed = True
    return types


@dataclass
class OwnershipMatrix:
    """Per principal and type: seeds owned, and ids seen in a listing without being owned."""

    actors: list[str]
    types: list[str]
    owned: dict[str, dict[str, int]] = field(default_factory=dict)
    seen: dict[str, dict[str, int]] = field(default_factory=dict)

    def owns(self, actor: str, template: str) -> bool:
        return self.owned.get(actor, {}).get(template, 0) > 0

    def to_dict(self) -> dict[str, Any]:
        return {"actors": self.actors, "types": self.types, "owned": self.owned, "seen": self.seen}


def compute_matrix(
    types: dict[str, ResourceType], pool: SeedPool, actors: Iterable[str]
) -> OwnershipMatrix:
    """Count seeds per (actor, type). Ownership is the seed's recorded owner; ``seen`` counts ids the actor listed
    in the seed's collection that it does not own (shared or other actors' objects)."""
    actor_list = list(actors)
    m = OwnershipMatrix(actors=actor_list, types=sorted(types))
    for a in actor_list:
        m.owned[a] = {t: 0 for t in types}
        m.seen[a] = {t: 0 for t in types}
    for res in pool.all_resources():
        t = types.get(res.operation_path)
        if t is None or res.owner not in m.owned:
            continue
        m.owned[res.owner][t.template] += 1
    for res in pool.all_resources():
        t = types.get(res.operation_path)
        if t is None or not res.collection_path:
            continue
        for a in actor_list:
            if res.owner != a and res.resource_id in pool.ids_for_path(res.collection_path, actor=a):
                m.seen[a][t.template] += 1
    return m


def cell_counts(types: dict[str, ResourceType], matrix: OwnershipMatrix) -> dict[str, int]:
    """``creatable`` cells (authenticated actor x creatable type) and how many of them are ``filled`` (owned)."""
    creatable = [(a, t) for a in matrix.actors for t, rt in types.items() if rt.creatable]
    filled = sum(1 for a, t in creatable if matrix.owns(a, t))
    return {"creatable": len(creatable), "filled": filled}
