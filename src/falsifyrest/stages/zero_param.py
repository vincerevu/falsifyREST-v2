"""Probe of parameter-free GET and safe POST operations for the role lattice and missing authentication."""
from __future__ import annotations

import dataclasses
import json
from typing import Any

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import AUTH_FLOW_PATH_RE
from falsifyrest.stages.selection import is_soft_capped
from falsifyrest.substrate.budget import BudgetExhaustedError
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    PRIMARY_ID_KEYS,
    Actor,
    Anchor,
    CaseResult,
    Observation,
    Probe,
    ScopeEvidenceSource,
    is_soft_error_obs,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import StageProbeEvidence, adjudicate_stage_probe

# Identifier-like values shorter than this (small integers, single letters) also occur as ordinary data.
_MIN_MARKER_LEN = 4


def _content(obs: Observation) -> Any:
    return obs.body_json if obs.body_json is not None else obs.body_text


def _canonical(content: Any) -> str:
    return json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)


def _has_record_collection(content: Any) -> bool:
    """A list of identified objects: reference data (locales, currencies) carries no record id and is not one."""
    if isinstance(content, list):
        return any(_is_identified(x) for x in content) or any(_has_record_collection(x) for x in content)
    if isinstance(content, dict):
        return any(_has_record_collection(v) for v in content.values())
    return False


def _is_identified(item: Any) -> bool:
    return isinstance(item, dict) and any(str(k).lower() in PRIMARY_ID_KEYS for k in item)


def _record_ids(content: Any) -> set[str]:
    """Primary-key values of the identified objects inside any list in ``content``."""
    out: set[str] = set()
    if isinstance(content, list):
        for item in content:
            if _is_identified(item):
                out |= {str(v) for k, v in item.items() if str(k).lower() in PRIMARY_ID_KEYS and v not in (None, "")}
            out |= _record_ids(item)
    elif isinstance(content, dict):
        for value in content.values():
            out |= _record_ids(value)
    return out


def _scalars(content: Any) -> set[str]:
    if isinstance(content, dict):
        return set().union(*(_scalars(v) for v in content.values())) if content else set()
    if isinstance(content, list):
        return set().union(*(_scalars(v) for v in content)) if content else set()
    return {str(content)} if content not in (None, "") else set()


def _subject_markers(seed_pool: SeedPool | None, identity: IdentityBinder) -> set[str]:
    markers = set(identity.known_identity_values())
    if seed_pool is not None:
        # Only a record some callers see and others do not names a subject; one every caller lists is shared.
        markers.update(seed_pool.restricted_ids())
    return {m for m in markers if len(m) >= _MIN_MARKER_LEN}


def uniform_non_subject(
    anon: list[Any], authenticated: list[Any], markers: set[str], shared_ids: set[str] | frozenset[str] = frozenset()
) -> bool:
    """True when anonymous content equals every authenticated caller's and names no restricted record or principal.

    A list of identified records counts only when every record in it is one several callers were seen listing: a record
    the tool knows nothing about may be anyone's.
    """
    if not anon or not authenticated:
        return False
    reference = _canonical(anon[0])
    if any(_canonical(c) != reference for c in [*anon, *authenticated]):
        return False
    if _has_record_collection(anon[0]):
        ids = _record_ids(anon[0])
        if not ids or not ids <= set(shared_ids):
            return False
    text = anon[0] if isinstance(anon[0], str) else None
    if text is not None:
        return not any(m in text for m in markers)
    return not (_scalars(anon[0]) & markers)


def _item_route_of(collection: str, template: str) -> bool:
    """``template`` is ``collection`` followed by exactly one path parameter segment."""
    parts = template.rstrip("/").split("/")
    return len(parts) >= 2 and parts[-1].startswith("{") and parts[-1].endswith("}") and (
        "/".join(parts[:-1]).rstrip("/") == collection
    )


def comparable_read_keys(openapi: OpenAPISpec, operation_key: str) -> set[str]:
    """Reads comparable to a collection read for anonymous access: the read itself and its item route."""
    method, _, path = operation_key.partition(" ")
    collection = path.rstrip("/")
    out = {operation_key}
    for op in openapi.operations_by_method(method or "GET"):
        if op.path.rstrip("/") == collection or _item_route_of(collection, op.path):
            out.add(op.key)
    return out


def observed_anonymous_refusal(
    openapi: OpenAPISpec, operation_key: str, observations: list[Observation], actors: dict[str, Actor]
) -> Anchor | None:
    """The first anonymous 401/403 recorded on a read comparable to ``operation_key``, as an anchor (M3)."""
    keys = comparable_read_keys(openapi, operation_key)
    for obs in observations:
        actor = actors.get(obs.probe.actor)
        anonymous = actor.anonymous if actor is not None else obs.probe.actor == "anonymous"
        if not anonymous or obs.status_code not in (401, 403) or obs.operation_key not in keys:
            continue
        return Anchor(
            kind="SERVER_REFUSAL",
            source=ScopeEvidenceSource.SERVER_REFUSAL,
            operation=obs.operation_key,
            actor=obs.probe.actor,
            statuses=(obs.status_code,),
            detail=f"Anonymous refused on {obs.probe.method} {obs.probe.path}",
        )
    return None


def readjudicate_noauth(
    cases: list[CaseResult],
    evidence: dict[str, StageProbeEvidence],
    *,
    openapi: OpenAPISpec,
    observations: list[Observation],
    actors: dict[str, Actor],
) -> None:
    """M3: decide each NOAUTH case again, in place, once the whole run's anonymous refusals are recorded."""
    for i, case in enumerate(cases):
        ev = evidence.get(case.case_id)
        if ev is None:
            continue
        again = adjudicate_stage_probe(
            dataclasses.replace(
                ev,
                require_observed_refusal=True,
                anonymous_refusal=observed_anonymous_refusal(openapi, ev.operation, observations, actors),
            )
        )
        if again is not None:
            cases[i] = again


def zero_param_get_targets(
    openapi: OpenAPISpec,
    identity: IdentityBinder,
    priors: NamePriors,
    seed_pool: SeedPool | None,
) -> tuple[list[tuple[Any, str]], set[str]]:
    """Read operations probed without seeds: 0-param GETs and 1-param ``<base>/{param}/<word>`` GETs whose value is
    an enum or observed on the base collection. Returns ``[(operation, concrete path)]`` and the 0-param paths."""
    self_path = identity.endpoint.path if identity.endpoint else None
    zero_gets = [
        op
        for op in openapi.operations_by_method("GET")
        if not op.path_params and op.path != self_path and not priors.is_self_identity_path(op.path)
    ]
    zero_get_paths = {op.path.rstrip("/") for op in zero_gets}

    get_targets: list[tuple[Any, str]] = [(op, op.path) for op in zero_gets]
    for op in openapi.operations_by_method("GET"):
        if len(op.path_params) != 1 or priors.is_self_identity_path(op.path):
            continue
        parts = [p for p in op.path.strip("/").split("/") if p]
        if len(parts) < 3 or not (parts[-2].startswith("{") and parts[-2].endswith("}")) or parts[-1].startswith("{"):
            continue
        base_path = "/" + "/".join(parts[:-2])
        if base_path not in zero_get_paths:
            continue
        param_name = op.path_params[0]
        enum_vals = openapi.path_param_enum_values(op).get(param_name, [])
        if not enum_vals and seed_pool is not None:
            enum_vals = seed_pool.observed_values_matching_param(base_path, param_name, limit=2)
        for val in enum_vals[:2]:
            get_targets.append((op, op.path.replace(f"{{{param_name}}}", val)))

    return get_targets, zero_get_paths


def probe_zero_param_functions(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity: IdentityBinder,
    observer: EffectObserver,
    priors: NamePriors,
    queries: QueryCarrier | None = None,
    seed_pool: SeedPool | None = None,
    fixtures: FixtureManager | None = None,
    disposable: bool = False,
    ids_by_collection: bool = False,
    same_query: bool = False,
    default_security_prior: bool = False,
    noauth_evidence: dict[str, StageProbeEvidence] | None = None,
) -> list[CaseResult]:
    """Probe 0-param GETs, enum/observed 1-param static-suffix GETs, and safe 0-param POSTs for Role Lattice & NoAuth.

    False-positive guards (all off by default): ``ids_by_collection`` (M1) checks listed ids against the ids shared
    in the probed collection only; ``same_query`` (M2) sends anonymous an authenticated caller's query and compares
    content obtained with that query only; ``default_security_prior`` (M4) marks the spec-wide default requirement
    as a prior. ``noauth_evidence``, when given, receives each NOAUTH case's evidence for a later decision (M3).
    """
    get_targets, zero_get_paths = zero_param_get_targets(openapi, identity, priors, seed_pool)
    default_security = openapi.default_security_keys() if default_security_prior else frozenset()
    cases: list[CaseResult] = []
    seq = 0
    for op, concrete_path in get_targets:
        if is_soft_capped(client.deadline, fraction=0.25):
            break
        auth_contents: list[Any] = []
        auth_queries: list[dict[str, Any]] = []  # the query each entry of ``auth_contents`` was obtained with
        every_auth_served = True  # every authenticated caller got a 2xx: the content is the same for all
        for actor in client.actors.values():
            if actor.anonymous or not client.budget.can_afford(1) or is_soft_capped(client.deadline, fraction=0.25):
                continue
            actor_query = queries.queries_for(op.key, actor.name) if queries is not None else {}
            for _ in range(2):
                if not client.budget.can_afford(1) or is_soft_capped(client.deadline, fraction=0.25):
                    break
                seq += 1
                try:
                    obs = client.send(
                        Probe(f"fn:{actor.name}:{seq}", actor.name, "GET", concrete_path, query=actor_query, tag="function_probe")
                    )
                except (ProtectedOperationError, BudgetExhaustedError):
                    break
                if obs.error or (obs.status_code is not None and obs.status_code >= 500):
                    every_auth_served = False
                    break
                if obs.is_2xx and not is_soft_error_obs(obs):
                    auth_contents.append(_content(obs))
                    auth_queries.append(dict(actor_query))
                else:
                    every_auth_served = False

        if op.path_params or not client.budget.can_afford(2) or is_soft_capped(client.deadline, fraction=0.25):
            continue
        anon_query = queries.queries_for(op.key, "anonymous") if queries is not None else {}
        compared = auth_contents
        if same_query:
            # Like with like: anonymous is sent the query the first authenticated caller was sent, and only content
            # obtained with that same query is compared.
            if auth_queries:
                anon_query = dict(auth_queries[0])
            compared = [c for c, q in zip(auth_contents, auth_queries, strict=True) if _canonical(q) == _canonical(anon_query)]
        anon_obs = []
        for _ in range(2):
            seq += 1
            try:
                anon_obs.append(
                    client.send(Probe(f"fn:anon:{seq}", "anonymous", "GET", concrete_path, query=anon_query, tag="anon_probe"))
                )
            except (ProtectedOperationError, BudgetExhaustedError):
                break
        reproduced = len(anon_obs) == 2 and all(observer.observe_read(o).has_effect for o in anon_obs)
        statuses = tuple(o.status_code for o in anon_obs if o.status_code is not None)
        if seed_pool is None:
            shared: set[str] | frozenset[str] = frozenset()
        elif ids_by_collection:
            shared = seed_pool.shared_ids_in(concrete_path)
        else:
            shared = seed_pool.shared_ids()
        uniform = reproduced and every_auth_served and uniform_non_subject(
            [_content(o) for o in anon_obs],
            compared,
            _subject_markers(seed_pool, identity),
            shared,
        )
        evidence = StageProbeEvidence(
            kind="NOAUTH",
            case_id=f"noauth:{op.key}:anonymous",
            operation=op.key,
            tester="anonymous",
            reproduced=reproduced,
            spec_requires_auth=op.requires_auth,
            explicit_security=isinstance(op.raw, dict) and "security" in op.raw,
            uniform_non_subject=uniform,
            spec_security_default=op.key in default_security,
            statuses=statuses,
            measurements={
                "primary_statuses": list(statuses),
                "spec_requires_auth": op.requires_auth,
                "uniform_non_subject": uniform,
                "authenticated_samples": len(auth_contents),
            },
        )
        noauth = adjudicate_stage_probe(evidence)
        if noauth is not None:
            cases.append(noauth)
            if noauth_evidence is not None:
                noauth_evidence[noauth.case_id] = evidence

    if disposable and fixtures is not None:
        auth_actor_names = [a.name for a in client.actors.values() if not a.anonymous]
        zero_posts = [
            op
            for op in openapi.operations_by_method("POST")
            if not op.path_params
            and not priors.is_self_identity_path(op.path)
            and not AUTH_FLOW_PATH_RE.search(op.path)
        ]
        # Probe collection-paired POSTs first, then standalone action POSTs (capped for budget hygiene).
        paired_posts, standalone_posts = [], []
        for post_op in zero_posts:
            p_norm = post_op.path.rstrip("/")
            parent_norm = "/" + "/".join(p_norm.strip("/").split("/")[:-1]) if "/" in p_norm.strip("/") else ""
            if p_norm in zero_get_paths or parent_norm in zero_get_paths:
                paired_posts.append(post_op)
            elif post_op.request_schema:
                standalone_posts.append(post_op)
        for post_op in [*paired_posts, *standalone_posts[:25]]:
            if is_soft_capped(client.deadline, fraction=0.32):
                break
            for actor_name in auth_actor_names:
                if not client.budget.can_afford(2) or is_soft_capped(client.deadline, fraction=0.32):
                    break
                for _ in range(2):
                    if not client.budget.can_afford(2) or is_soft_capped(client.deadline, fraction=0.32):
                        break
                    post_obs = fixtures.probe_zero_param_post(
                        actor=actor_name,
                        post_op=post_op,
                        cleanup_actors=auth_actor_names,
                    )
                    if (
                        post_obs is None
                        or post_obs.error
                        or post_obs.status_code in (400, 404, 405, 422)
                        or (post_obs.status_code is not None and post_obs.status_code >= 500)
                        or is_soft_error_obs(post_obs)
                    ):
                        break
    return cases
