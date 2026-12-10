"""Linear 5-stage scan pipeline orchestrator.

Stages:
  1. Substrate  — OpenAPI, Budget, Deadline, Sanitizer, HTTPClient
  2. Grounding  — /me IdentityBinder, Acquisition -> SeedPool, optional LLM proposals
  3. Grid       — 0-param function probes + 4-axis Evidence Grid (READ/WRITE/DELETE/STATE/LIFECYCLE)
  4. Global     — Passive Role Lattice (BFLA) + Subject Exposure (0 extra HTTP requests)
  5. Verdict    — Pure Adjudicator -> Confidence Scorer -> Sanitized Reporter
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import RunConfig
from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.grid.axes import Action
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.acquisition import acquire_from_trace, acquire_live_seeds
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.llm_proposer import LLMProposer, discover_lifecycle_pairs_from_spec
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.substrate.budget import BudgetExhaustedError, Deadline, DeadlineExpiredError, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    EvidenceTier,
    Finding,
    Probe,
    Verdict,
    ViolationBasis,
)
from falsifyrest.substrate.openapi import OpenAPISpec, load_openapi
from falsifyrest.substrate.sanitizer import Sanitizer
from falsifyrest.verdict.adjudicator import (
    adjudicate_grid_evidence,
    adjudicate_role_anomaly,
    adjudicate_subject_exposure,
)
from falsifyrest.verdict.reporter import write_run_outputs
from falsifyrest.verdict.scorer import group_findings


@dataclass
class ScanSummary:
    """In-memory handle returned by ``run_scan`` alongside the persisted files."""

    output_paths: dict[str, Path]
    cases: list[CaseResult]
    findings: list[Finding]
    budget_summary: dict[str, int]
    deadline_summary: dict[str, Any]
    seed_count: int
    stopped_early: str | None = None


def _probe_zero_param_functions(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity: IdentityBinder,
    observer: EffectObserver,
    priors: NamePriors,
) -> list[CaseResult]:
    """Probe 0-param GET operations across all actors (populates Role Lattice & catches NoAuth)."""
    self_path = identity.endpoint.path if identity.endpoint else None
    zero_gets = [
        op
        for op in openapi.operations_by_method("GET")
        if not op.path_params
        and op.path != self_path
        and not priors.is_self_identity_path(op.path)
    ]

    cases: list[CaseResult] = []
    seq = 0
    for op in zero_gets:
        # 1. Probe authenticated actors (2x so both refusals and exposures meet repetition >= 2)
        for actor in client.actors.values():
            if actor.anonymous or not client.budget.can_afford(1):
                continue
            for _ in range(2):
                if not client.budget.can_afford(1):
                    break
                seq += 1
                try:
                    obs = client.send(Probe(f"fn:{actor.name}:{seq}", actor.name, "GET", op.path, tag="function_probe"))
                except (ProtectedOperationError, BudgetExhaustedError):
                    break
                if obs.error or (obs.status_code is not None and obs.status_code >= 500):
                    break

        # 2. Check anonymous access (NoAuth) on auth-required 0-param endpoints (and sample public endpoints)
        if not client.budget.can_afford(2):
            continue
        anon_obs = []
        for _ in range(2):
            seq += 1
            try:
                anon_obs.append(client.send(Probe(f"fn:anon:{seq}", "anonymous", "GET", op.path, tag="anon_probe")))
            except (ProtectedOperationError, BudgetExhaustedError):
                break
        if len(anon_obs) == 2 and all(observer.observe_read(o).has_effect for o in anon_obs):
            if op.requires_auth is True:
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
    return cases


def run_scan(
    config: RunConfig,
    *,
    transport: httpx.BaseTransport | None = None,
    llm_transport: httpx.BaseTransport | None = None,
) -> ScanSummary:
    """Execute the complete 5-stage falsifyREST v2 scan and persist sanitized outputs."""
    # Stage 1: Substrate
    openapi = load_openapi(config.target.openapi)
    budget = RequestBudget(limit=config.budget.max_requests)
    deadline = Deadline(timeout_seconds=config.budget.timeout_seconds)
    sanitizer = Sanitizer(config.collect_secrets())
    priors = NamePriors(enabled=config.priors.enable_name_priors)
    observer = EffectObserver()
    queries = QueryCarrier()
    cases: list[CaseResult] = []
    stopped_early: str | None = None

    with HTTPClient(
        base_url=config.target.base_url,
        actors=list(config.actors),
        budget=budget,
        deadline=deadline,
        openapi=openapi,
        is_protected=lambda m, p: is_protected_operation(m, p, explicit_protected=config.safety.protected_operations),
        transport=transport,
    ) as client:
        # Stage 2: Grounding
        identity = IdentityBinder(client=client, openapi=openapi, priors=priors)
        fixtures = FixtureManager(client=client, openapi=openapi)
        runner = ExperimentRunner(
            client=client,
            identity=identity,
            fixtures=fixtures,
            observer=observer,
            queries=queries,
        )
        pool = SeedPool()
        llm = LLMProposer(config.llm, transport=llm_transport)

        try:
            verified_identities = identity.bootstrap()
            if config.target.trace_path and config.target.trace_path.is_file():
                acquire_from_trace(
                    trace_path=config.target.trace_path,
                    openapi=openapi,
                    seed_pool=pool,
                    queries=queries,
                    tenants={a.name: a.tenant for a in config.actors},
                )
            acquire_live_seeds(
                client=client,
                openapi=openapi,
                identity_binder=identity,
                seed_pool=pool,
                queries=queries,
                priors=priors,
                disposable=config.target.disposable,
            )

            declared_channels = llm.propose_declared_channels(openapi)
            lifecycle_pairs = discover_lifecycle_pairs_from_spec(openapi, priors=priors)

            # Stage 3: Zero-param function probes + 4-axis Evidence Grid
            cases.extend(
                _probe_zero_param_functions(
                    client=client,
                    openapi=openapi,
                    identity=identity,
                    observer=observer,
                    priors=priors,
                )
            )

            executor = CellExecutor(
                client=client,
                openapi=openapi,
                runner=runner,
                fixtures=fixtures,
                identity=identity,
                priors=priors,
                observer=observer,
                disposable=config.target.disposable,
            )
            resolver = GridResolver(
                executor=executor,
                actors=client.actors,
                max_cells_per_case=config.grid.max_cells_per_case,
                enable_state_axis=config.grid.enable_state_axis,
            )

            for resource in pool.all_resources():
                deadline.check()
                item_op = openapi.get("GET", resource.operation_path)
                req_auth = item_op.requires_auth if item_op else None

                # Test anonymous on auth-required item endpoints (NoAuth)
                if req_auth is True and budget.can_afford(3):
                    for ev in resolver.resolve_case(
                        resource=resource,
                        tester_name="anonymous",
                        action=Action.READ,
                        spec_requires_auth=req_auth,
                        declared_channels=declared_channels,
                    ):
                        cases.append(adjudicate_grid_evidence(ev))

                # Test authenticated cross-actor READ, WRITE, DELETE, and LIFECYCLE
                other_actors = [a for a in client.actors.values() if not a.anonymous and a.name != resource.owner]
                for tester in other_actors:
                    deadline.check()
                    if not budget.can_afford(3):
                        raise BudgetExhaustedError("Budget exhausted before next grid case")
                    for ev in resolver.resolve_case(
                        resource=resource,
                        tester_name=tester.name,
                        action=Action.READ,
                        spec_requires_auth=req_auth,
                        declared_channels=declared_channels,
                    ):
                        cases.append(adjudicate_grid_evidence(ev))

                    if config.grid.enable_write_delete and config.target.disposable and resource.collection_path:
                        for mut_action in (Action.WRITE, Action.DELETE):
                            if not budget.can_afford(15):
                                break
                            for ev in resolver.resolve_case(
                                resource=resource,
                                tester_name=tester.name,
                                action=mut_action,
                                spec_requires_auth=req_auth,
                                declared_channels=declared_channels,
                            ):
                                cases.append(adjudicate_grid_evidence(ev))

                    if (
                        config.grid.enable_lifecycle_revoke
                        and config.target.disposable
                        and resource.operation_path in lifecycle_pairs
                        and budget.can_afford(10)
                    ):
                        lc_ev = resolver.resolve_lifecycle_case(
                            resource=resource,
                            tester_name=tester.name,
                            pair=lifecycle_pairs[resource.operation_path],
                        )
                        cases.append(adjudicate_grid_evidence(lc_ev))

        except BudgetExhaustedError:
            stopped_early = "BUDGET_EXHAUSTED"
        except DeadlineExpiredError:
            stopped_early = "DEADLINE_EXPIRED"

        # Stage 4: Passive Global Oracles (0 extra HTTP requests — always run on collected ledger!)
        if config.global_oracles.role_lattice:
            server_roles = {
                name: ident.server_role
                for name, ident in verified_identities.items()
                if ident.server_role
            }
            for anomaly in analyze_role_lattice(
                observations=client.ledger,
                actors=client.actors,
                server_roles=server_roles,
            ):
                cases.append(adjudicate_role_anomaly(anomaly))

        if config.global_oracles.subject_exposure:
            id_values = {name: ident.unique_values for name, ident in verified_identities.items()}
            for event in analyze_subject_exposure(
                observations=client.ledger,
                actors=client.actors,
                identity_values=id_values,
            ):
                cases.append(adjudicate_subject_exposure(event))

    # Stage 5: Verdict Scoring & Sanitized Output Persistence
    findings = group_findings(cases)
    metadata = {
        "target_base_url": config.target.base_url,
        "openapi_path": str(config.target.openapi),
        "actor_count": len(config.actors),
        "seed_count": len(pool),
        "stopped_early": stopped_early,
        "priors_enabled": config.priors.enable_name_priors,
        "llm_enabled": config.llm.enabled,
        "llm_calls": llm.calls_made,
        "llm_cache_hits": llm.cache_hits,
        "budget": budget.summary(),
        "deadline": deadline.summary(),
    }
    output_paths = write_run_outputs(
        output_dir=config.output_dir,
        cases=cases,
        findings=findings,
        sanitizer=sanitizer,
        metadata=metadata,
    )
    return ScanSummary(
        output_paths=output_paths,
        cases=cases,
        findings=findings,
        budget_summary=budget.summary(),
        deadline_summary=deadline.summary(),
        seed_count=len(pool),
        stopped_early=stopped_early,
    )
