"""Probe of parameter-free GET and safe POST operations for the role lattice and missing authentication."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import (
    AUTH_FLOW_PATH_RE,
    PUBLIC_META_PATH_RE,
)
from falsifyrest.stages.selection import is_soft_capped
from falsifyrest.substrate.budget import BudgetExhaustedError
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    EvidenceTier,
    Probe,
    Verdict,
    ViolationBasis,
    is_soft_error_obs,
)
from falsifyrest.substrate.openapi import OpenAPISpec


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
) -> list[CaseResult]:
    """Probe 0-param GETs, enum/observed 1-param static-suffix GETs, and safe 0-param POSTs for Role Lattice & NoAuth."""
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

    cases: list[CaseResult] = []
    seq = 0
    for op, concrete_path in get_targets:
        if is_soft_capped(client.deadline, fraction=0.25):
            break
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
                    break

        if op.path_params or not client.budget.can_afford(2) or is_soft_capped(client.deadline, fraction=0.25):
            continue
        anon_query = queries.queries_for(op.key, "anonymous") if queries is not None else {}
        anon_obs = []
        for _ in range(2):
            seq += 1
            try:
                anon_obs.append(
                    client.send(Probe(f"fn:anon:{seq}", "anonymous", "GET", concrete_path, query=anon_query, tag="anon_probe"))
                )
            except (ProtectedOperationError, BudgetExhaustedError):
                break
        explicit_sec = isinstance(op.raw, dict) and "security" in op.raw
        is_inherited_public_meta = (not explicit_sec) and bool(PUBLIC_META_PATH_RE.search(op.path))
        if (
            len(anon_obs) == 2
            and all(observer.observe_read(o).has_effect for o in anon_obs)
            and op.requires_auth is True
            and not is_inherited_public_meta
        ):
            statuses = tuple(o.status_code for o in anon_obs if o.status_code is not None)
            cases.append(
                CaseResult(
                    case_id=f"noauth:{op.key}:anonymous",
                    operation=op.key,
                    tester="anonymous",
                    verdict=Verdict.VIOLATED,
                    reason="SPEC_AUTHENTICATION_VIOLATION",
                    violation_basis=ViolationBasis.SPEC_AUTHENTICATION,
                    evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                    anchors=[
                        Anchor(
                            kind="SPEC_AUTHENTICATION",
                            source=None,
                            operation=op.key,
                            actor="anonymous",
                            statuses=statuses,
                            detail="Anonymous 2xx effect on OpenAPI auth-required endpoint",
                        )
                    ],
                    measurements={"primary_statuses": list(statuses), "spec_requires_auth": True},
                )
            )

    if disposable and fixtures is not None:
        auth_actor_names = [a.name for a in client.actors.values() if not a.anonymous]
        zero_posts = [
            op
            for op in openapi.operations_by_method("POST")
            if not op.path_params
            and not priors.is_self_identity_path(op.path)
            and not AUTH_FLOW_PATH_RE.search(op.path)
        ]
        for post_op in zero_posts:
            if is_soft_capped(client.deadline, fraction=0.32):
                break
            p_norm = post_op.path.rstrip("/")
            parent_norm = "/" + "/".join(p_norm.strip("/").split("/")[:-1]) if "/" in p_norm.strip("/") else ""
            if p_norm not in zero_get_paths and parent_norm not in zero_get_paths:
                continue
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
