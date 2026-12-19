"""Passive refused-object exposure oracle.

The server refuses a tester an object by its own route (twice, while the owner reads it), yet another read
operation returns that same object to the same tester: same primary id and at least two distinctive values
of the owner's copy. The refusal is the server's own statement of scope, so the second channel contradicts
it. Strictly passive: works over recorded observations only (zero HTTP I/O).
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from falsifyrest.priors.vocabulary import ADMIN_ROLE_WORDS
from falsifyrest.substrate.models import (
    PRIMARY_ID_KEYS,
    Actor,
    Anchor,
    Observation,
    Resource,
    ScopeEvidenceSource,
    is_soft_error_obs,
)

MIN_REFUSALS = 2
MIN_EXPOSURES = 2
MIN_SHARED_VALUES = 2
MIN_VALUE_LENGTH = 8
# 404 rule: a not-found answer is a refusal only when another actor read the same path (2xx) within this many
# ledger entries of it, with no successful delete of the path in between: the object existed when it was refused.
NOT_FOUND_PROOF_WINDOW = 20
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$")


@dataclass(frozen=True)
class ObjectExposureEvent:
    """One object the server refused by id but returned to the same tester through another operation."""

    operation: str
    tester: str
    resource: Resource
    refused_operation: str
    refusal_statuses: tuple[int, ...]
    exposure_count: int
    shared_values: int
    anchor: Anchor


# Fields through which a server states that an object is visible to everyone: a true flag, or a visibility-like
# field whose value is "public". Names are compared lower-cased without separators.
_PUBLIC_FLAG_KEYS = frozenset({"public", "ispublic", "publiclyvisible", "publiclyaccessible", "publicaccess"})
_VISIBILITY_KEYS = frozenset({"visibility", "privacy", "accesslevel", "access", "sharing", "audience"})


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _flag_true(val: Any) -> bool:
    return val is True or (isinstance(val, str) and val.strip().lower() == "true")


def marks_public(body: Any) -> bool:
    """True when the object (top level, or a settings/metadata dict directly inside it) marks itself public."""
    if not isinstance(body, dict):
        return False
    levels = [body, *(v for v in body.values() if isinstance(v, dict))]
    for level in levels:
        for key, val in level.items():
            name = _norm_key(key)
            if name in _PUBLIC_FLAG_KEYS and _flag_true(val):
                return True
            if name in _VISIBILITY_KEYS and isinstance(val, str) and val.strip().lower() == "public":
                return True
    return False


def _distinctive_values(body: Any) -> set[str]:
    """Top-level string values long enough to identify one object (timestamps excluded)."""
    if not isinstance(body, dict):
        return set()
    out: set[str] = set()
    for key, val in body.items():
        if key in PRIMARY_ID_KEYS or not isinstance(val, str):
            continue
        text = val.strip()
        if len(text) >= MIN_VALUE_LENGTH and not _ISO_TS_RE.match(text):
            out.add(text)
    return out


def _embedded_copies(obj: Any, resource_id: str, *, depth: int = 0) -> list[dict[str, Any]]:
    """Every dict nested in ``obj`` whose primary id equals ``resource_id``."""
    if depth > 8:
        return []
    found: list[dict[str, Any]] = []
    if isinstance(obj, dict):
        for pk in PRIMARY_ID_KEYS:
            val = obj.get(pk)
            if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip() == resource_id:
                found.append(obj)
                break
        for val in obj.values():
            if isinstance(val, (dict, list)):
                found.extend(_embedded_copies(val, resource_id, depth=depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_embedded_copies(item, resource_id, depth=depth + 1))
    return found


def _string_values(obj: dict[str, Any]) -> set[str]:
    return {v.strip() for v in obj.values() if isinstance(v, str)}


def _is_readable_json(obs: Observation) -> bool:
    return obs.is_2xx and obs.is_json and not obs.is_html and not is_soft_error_obs(obs)


def _is_admin(actor: Actor) -> bool:
    return any(w in actor.role.lower() for w in ADMIN_ROLE_WORDS)


def _opened_elsewhere(open_paths: dict[tuple[str, str], set[str]], obs: Observation) -> bool:
    """True when the refused actor read another object through the same operation."""
    paths = open_paths.get((obs.probe.actor, obs.operation_key or ""), set())
    return bool(paths - {obs.probe.path})


def _concrete(path: str) -> str:
    return path.split("?", 1)[0]


def not_found_existence_proven(
    observations: list[Observation], index: int, *, window: int = NOT_FOUND_PROOF_WINDOW
) -> bool:
    """Whether the object behind the not-found answer ``observations[index]`` is shown to exist at that time: another
    actor read the same path with a clean 2xx within ``window`` ledger entries, and nothing deleted it in between.
    Any other answer is returned as proven (the rule is about 404/410 only)."""
    obs = observations[index]
    if obs.status_code not in (404, 410):
        return True
    path = _concrete(obs.probe.path)
    lo, hi = max(0, index - window), min(len(observations), index + window + 1)
    for j in range(lo, hi):
        o = observations[j]
        if j == index or o.probe.actor == obs.probe.actor or _concrete(o.probe.path) != path:
            continue
        if o.probe.method.upper() != "GET" or not _is_readable_json(o):
            continue
        a, b = sorted((j, index))
        deleted = any(
            observations[k].probe.method.upper() == "DELETE"
            and _concrete(observations[k].probe.path) == path
            and observations[k].is_2xx
            for k in range(a + 1, b)
        )
        if not deleted:
            return True
    return False


def _refusals_and_owner_bodies(
    observations: list[Observation],
    seeds_by_path: dict[str, Resource],
    actors: dict[str, Actor],
    not_found_proof: bool = False,
) -> tuple[dict[tuple[str, str], list[int]], dict[str, Any]]:
    refusals: dict[tuple[str, str], list[int]] = defaultdict(list)
    owner_bodies: dict[str, Any] = {}
    # (actor, operation) pairs the actor read successfully on some object: the route is open to that actor,
    # so a refusal on one object there is about the object, not about a function the actor lacks.
    open_paths: dict[tuple[str, str], set[str]] = defaultdict(set)
    for o in observations:
        if o.operation_key and o.probe.method.upper() == "GET" and _is_readable_json(o):
            open_paths[(o.probe.actor, o.operation_key)].add(o.probe.path)
    for index, obs in enumerate(observations):
        if obs.probe.method.upper() != "GET":
            continue
        res = seeds_by_path.get(obs.probe.path)
        actor = actors.get(obs.probe.actor)
        if res is None or actor is None or actor.anonymous:
            continue
        if obs.probe.actor == res.owner:
            if _is_readable_json(obs) and isinstance(obs.body_json, dict):
                owner_bodies[res.item_path] = obs.body_json
        elif (
            obs.is_denied
            and obs.status_code is not None
            and not _is_admin(actor)
            and _opened_elsewhere(open_paths, obs)
            and (not not_found_proof or not_found_existence_proven(observations, index))
        ):
            refusals[(obs.probe.actor, res.item_path)].append(obs.status_code)
    return refusals, owner_bodies


def analyze_object_exposure(
    *,
    observations: list[Observation],
    actors: dict[str, Actor],
    seeds: list[Resource],
    skip_public: bool = False,
    not_found_proof: bool = False,
) -> list[ObjectExposureEvent]:
    """Find objects refused by id to a tester but returned to that tester by another read operation.

    With ``skip_public`` (M5), an object whose owner copy marks it public is no target: a refusal on one route of
    an object the server itself calls public speaks for that route's scope, not for the object.

    With ``not_found_proof`` (404 rule), a 404/410 counts as a refusal only when ``not_found_existence_proven``.
    """
    seeds_by_path = {r.item_path: r for r in seeds if r.owner in actors}
    refusals, owner_bodies = _refusals_and_owner_bodies(observations, seeds_by_path, actors, not_found_proof)
    targets: dict[str, list[tuple[Resource, set[str], tuple[int, ...]]]] = defaultdict(list)
    for (tester, item_path), statuses in refusals.items():
        if skip_public and marks_public(owner_bodies.get(item_path)):
            continue
        values = _distinctive_values(owner_bodies.get(item_path))
        if len(statuses) >= MIN_REFUSALS and len(values) >= MIN_SHARED_VALUES:
            targets[tester].append((seeds_by_path[item_path], values, tuple(statuses[:4])))

    hits: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for obs in observations:
        tester = obs.probe.actor
        if tester not in targets or obs.probe.method.upper() != "GET" or not _is_readable_json(obs):
            continue
        op_key = obs.operation_key or f"GET {obs.probe.path}"
        for res, values, _ in targets[tester]:
            if obs.probe.path == res.item_path:
                continue
            best = max(
                (len(values & _string_values(copy)) for copy in _embedded_copies(obs.body_json, res.resource_id)),
                default=0,
            )
            if best >= MIN_SHARED_VALUES:
                hits[(tester, res.item_path, op_key)].append(best)

    events: list[ObjectExposureEvent] = []
    for (tester, item_path, op_key), shared in sorted(hits.items()):
        if len(shared) < MIN_EXPOSURES:
            continue
        res = seeds_by_path[item_path]
        refused = next(s for r, _, s in targets[tester] if r.item_path == item_path)
        refused_op = f"GET {res.operation_path}"
        events.append(
            ObjectExposureEvent(
                operation=op_key,
                tester=tester,
                resource=res,
                refused_operation=refused_op,
                refusal_statuses=refused,
                exposure_count=len(shared),
                shared_values=min(shared),
                anchor=Anchor(
                    kind="SERVER_REFUSAL",
                    source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                    operation=refused_op,
                    actor=tester,
                    statuses=refused,
                    detail=f"Refused {res.item_path} {refused} but {op_key} returned the same object",
                ),
            )
        )
    return events
