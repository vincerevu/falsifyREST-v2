"""Pure planning for state-complete and sharing-aware synthesis (no requests).

* ``discover_state_transitions``: per creatable resource type, the ways the spec lets an owner move an object into
  another lifecycle state: a ``POST`` item sub-action (``/things/{id}/archive``) or a ``PATCH``/``PUT`` of an
  enum-typed status field. Destructive words and access-control fields are never used as a state.
* ``discover_share_routes``: per creatable type, the item sub-route through which the owner grants another
  principal access (``POST /things/{id}/members``), with its grantee/level fields and the matching revoke route.
* ``choose_peer``: the actor an object is shared with: same tenant first, never a higher role than the owner.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from falsifyrest.priors.lifecycle import (
    DESTRUCTIVE_STATE_WORDS,
    LOW_ACCESS_WORDS,
    SHARE_GRANTEE_FIELD_WORDS,
    SHARE_LEVEL_FIELD_WORDS,
    SHARE_ROUTE_WORDS,
    STATE_ACTION_WORDS,
    STATE_FIELD_WORDS,
)
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.priors.vocabulary import ADMIN_ROLE_WORDS, AUTH_FLOW_PATH_RE, READONLY_ROLE_WORDS
from falsifyrest.stages.ownership_matrix import ResourceType
from falsifyrest.substrate.models import Actor, Operation
from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload


@dataclass(frozen=True)
class StateTransition:
    """One way to put an object of ``template`` into a non-default lifecycle state."""

    template: str
    kind: str  # "field" (update an enum-typed status field) or "action" (POST item sub-action)
    state: str  # label stored on the seed, e.g. "status=closed" or "archive"
    method: str
    path: str  # item template (field) or action template (action)
    field: str = ""
    value: Any = None
    body: Any = None


@dataclass(frozen=True)
class ShareRoute:
    """How the owner of an object of ``template`` grants a peer access to it."""

    template: str
    grant_path: str
    member_field: str
    level_field: str = ""
    level_value: Any = None
    revoke_method: str = "DELETE"
    revoke_path: str = ""  # empty: no revoke route, deleting the object ends the share
    revoke_by_member: bool = False  # revoke path ends in a parameter (the grant's id or the grantee)
    body: Any = None  # schema-valid body for the grant, the grantee field is filled at run time


def _tail(template: str, path: str) -> str | None:
    """The single literal segment ``path`` adds to the item ``template``, else None."""
    prefix = template.rstrip("/") + "/"
    if not path.startswith(prefix):
        return None
    rest = path[len(prefix):].strip("/")
    return rest if rest and "/" not in rest and not rest.startswith("{") else None


def _word(segment: str) -> str:
    return re.sub(r"[-\s]", "_", segment.lower())


def _blocked(priors: NamePriors, protected: Iterable[str], op: Operation) -> bool:
    return is_protected_operation(op.method, op.path, explicit_protected=protected) or bool(
        AUTH_FLOW_PATH_RE.search(op.path)
    ) or priors.is_self_identity_path(op.path)


def _props(op: Operation | None) -> dict[str, Any]:
    schema = op.request_schema if op is not None else None
    props = schema.get("properties") if isinstance(schema, dict) else None
    return props if isinstance(props, dict) else {}


def _field_transitions(
    openapi: OpenAPISpec, priors: NamePriors, protected: tuple[str, ...], rt: ResourceType
) -> list[StateTransition]:
    out: list[StateTransition] = []
    for method in ("PATCH", "PUT"):
        op = openapi.get(method, rt.template)
        if op is None or _blocked(priors, protected, op):
            continue
        for name, sch in _props(op).items():
            low = name.lower()
            if not isinstance(sch, dict) or sch.get("readOnly") or priors.is_access_control_field(name):
                continue
            enum = sch.get("enum")
            if not isinstance(enum, list) or not any(w in low for w in STATE_FIELD_WORDS):
                continue
            for value in enum:
                if isinstance(value, str) and value and _word(value) not in DESTRUCTIVE_STATE_WORDS:
                    out.append(StateTransition(rt.template, "field", f"{name}={value}", method, rt.template, name, value))
        if out:
            break
    return out


def _action_transitions(
    openapi: OpenAPISpec, priors: NamePriors, protected: tuple[str, ...], rt: ResourceType
) -> list[StateTransition]:
    out: list[StateTransition] = []
    for op in openapi.operations_by_method("POST"):
        tail = _tail(rt.template, op.path)
        word = _word(tail) if tail else ""
        if word not in STATE_ACTION_WORDS or word in DESTRUCTIVE_STATE_WORDS or _blocked(priors, protected, op):
            continue
        if priors.is_membership_path(op.path):
            continue
        body = generate_payload(op.request_schema, seed="state", required_only=True) if op.request_schema else None
        out.append(StateTransition(rt.template, "action", word, "POST", op.path, body=body or None))
    return sorted(out, key=lambda t: t.path)


def discover_state_transitions(
    openapi: OpenAPISpec,
    priors: NamePriors,
    types: dict[str, ResourceType],
    protected: Iterable[str] = (),
    max_states: int = 2,
) -> dict[str, list[StateTransition]]:
    """Creatable type -> at most ``max_states`` transitions (status-field values first, then item sub-actions)."""
    prot = tuple(protected)
    plan: dict[str, list[StateTransition]] = {}
    for template, rt in sorted(types.items()):
        if not rt.creatable or max_states <= 0:
            continue
        found = _field_transitions(openapi, priors, prot, rt) + _action_transitions(openapi, priors, prot, rt)
        if found:
            plan[template] = found[:max_states]
    return plan


def _lowest_level(values: list[Any]) -> Any:
    for v in values:
        if isinstance(v, str) and any(w in v.lower() for w in LOW_ACCESS_WORDS):
            return v
    return values[0] if values else None


def _first_matching(props: dict[str, Any], words: Iterable[str]) -> str:
    for word in words:
        for name, sch in props.items():
            if word in name.lower() and isinstance(sch, dict) and not sch.get("readOnly"):
                return name
    return ""


def _revoke_route(openapi: OpenAPISpec, grant_path: str) -> tuple[str, bool]:
    """``(path, ends_in_parameter)`` of the route that takes a grant back, ``("", False)`` when there is none."""
    prefix = grant_path.rstrip("/") + "/"
    under = [
        d for d in openapi.operations_by_method("DELETE")
        if d.path.startswith(prefix) and re.fullmatch(r"\{[^/{}]+\}", d.path[len(prefix):].strip("/"))
    ]
    if len(under) == 1:
        return under[0].path, True
    same = openapi.get("DELETE", grant_path)
    return (same.path, False) if same is not None else ("", False)


def discover_share_routes(
    openapi: OpenAPISpec,
    priors: NamePriors,
    types: dict[str, ResourceType],
    protected: Iterable[str] = (),
) -> tuple[dict[str, ShareRoute], dict[str, str]]:
    """Creatable type -> its share route, plus why other candidate routes were left alone."""
    prot = tuple(protected)
    routes: dict[str, ShareRoute] = {}
    skipped: dict[str, str] = {}
    for template, rt in sorted(types.items()):
        if not rt.creatable:
            continue
        for op in sorted(openapi.operations_by_method("POST"), key=lambda o: o.path):
            tail = _tail(template, op.path)
            if tail is None or _word(tail) not in SHARE_ROUTE_WORDS or template in routes:
                continue
            if _blocked(priors, prot, op):
                skipped[op.path] = "protected_or_auth_flow"
                continue
            props = _props(op)
            member = _first_matching(props, SHARE_GRANTEE_FIELD_WORDS)
            if not member:
                skipped[op.path] = "no_grantee_field"
                continue
            level = _first_matching({k: v for k, v in props.items() if k != member}, SHARE_LEVEL_FIELD_WORDS)
            level_value = None
            if level:
                enum = props[level].get("enum")
                level_value = _lowest_level(enum) if isinstance(enum, list) else None
            body = generate_payload(op.request_schema, seed="share", required_only=True) or {}
            revoke_path, by_member = _revoke_route(openapi, op.path)
            if revoke_path and is_protected_operation("DELETE", revoke_path, explicit_protected=prot):
                revoke_path, by_member = "", False
            routes[template] = ShareRoute(
                template=template, grant_path=op.path, member_field=member, level_field=level,
                level_value=level_value, revoke_path=revoke_path, revoke_by_member=by_member,
                body=body if isinstance(body, dict) else {},
            )
    return routes, skipped


def role_rank(role: str) -> int:
    low = role.lower()
    if any(w in low for w in ADMIN_ROLE_WORDS):
        return 2
    return 0 if any(w in low for w in READONLY_ROLE_WORDS) else 1


def choose_peer(owner: Actor, candidates: Iterable[Actor]) -> Actor | None:
    """The actor to share with: same tenant first, then the highest role not above the owner's. Never anonymous."""
    pool = [a for a in candidates if a.name != owner.name and not a.anonymous and role_rank(a.role) <= role_rank(owner.role)]
    if not pool:
        return None
    return sorted(pool, key=lambda a: (a.tenant != owner.tenant, -role_rank(a.role), a.name))[0]
