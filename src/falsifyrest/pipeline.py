"""Linear 5-stage scan pipeline orchestrator.

Stages:
  1. Substrate  — OpenAPI, Budget, Deadline, Sanitizer, HTTPClient
  2. Grounding  — /me IdentityBinder, Acquisition -> SeedPool, optional LLM proposals
  3. Grid       — 0-param function probes + balanced round-robin 4-axis Evidence Grid
                  (Pass 1: READ/NoAuth/P2 across all operations; Pass 2: multi-field WRITE,
                   DELETE, POST sub-actions, and C4 Lifecycle)
  4. Global     — Passive Role Lattice (BFLA) + Subject Exposure (0 extra HTTP requests)
  5. Verdict    — Pure Adjudicator -> Confidence Scorer -> Sanitized Reporter
"""
from __future__ import annotations

from collections import defaultdict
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
from falsifyrest.grounding.acquisition import (
    acquire_from_trace,
    acquire_live_seeds,
    find_item_operation,
    find_item_post_actions,
    harvest_query_scoped_collections,
)
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.llm_proposer import LLMProposer, discover_lifecycle_pairs_from_spec
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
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
    Resource,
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
from falsifyrest.verdict.scorer import ablation_summary, group_findings


@dataclass
class ScanSummary:
    """In-memory handle returned by ``run_scan`` alongside the persisted files."""

    output_paths: dict[str, Path]
    cases: list[CaseResult]
    findings: list[Finding]
    budget_summary: dict[str, Any]
    deadline_summary: dict[str, Any]
    seed_count: int
    stopped_early: str | None = None


def _resource_access_priority(res: Resource, priors: NamePriors | None) -> int:
    """Rank resources for seed selection: RESTRICTED/private (0) < neutral (1) < OPEN/public (2)."""
    if priors is None or not priors.enabled or not isinstance(res.body, dict):
        return 1
    body = res.body.get("data") if isinstance(res.body.get("data"), dict) else res.body
    for k, v in body.items():
        if not priors.is_access_control_field(k):
            continue
        if isinstance(v, str):
            cls = priors.classify_access_enum_value(v)
            if cls == "RESTRICTED":
                return 0
            if cls == "OPEN":
                return 2
        elif isinstance(v, bool):
            is_priv_key = "private" in k.lower()
            if (is_priv_key and v) or (not is_priv_key and not v):
                return 0
            return 2
    return 1


def _select_balanced_resources(
    pool: SeedPool,
    *,
    max_per_operation: int,
    priors: NamePriors | None = None,
) -> list[Resource]:
    """Select up to ``max_per_operation`` seeds per operation (preferring restricted & diverse owners) and interleave."""
    cap = max(1, max_per_operation)
    by_op: dict[str, list[Resource]] = defaultdict(list)
    for res in pool.all_resources():
        by_op[res.operation_path].append(res)

    selected_by_op: list[list[Resource]] = []
    for op_path in sorted(by_op.keys()):
        group = sorted(by_op[op_path], key=lambda r: _resource_access_priority(r, priors))
        chosen: list[Resource] = []
        seen_owners: set[str] = set()
        # First pass: one seed per distinct owner (restricted/private seeds come first)
        for res in group:
            if len(chosen) >= cap:
                break
            if res.owner not in seen_owners:
                seen_owners.add(res.owner)
                chosen.append(res)
        # Second pass: fill remaining slots up to cap
        if len(chosen) < cap:
            chosen_ids = {r.resource_id for r in chosen}
            for res in group:
                if len(chosen) >= cap:
                    break
                if res.resource_id not in chosen_ids:
                    chosen_ids.add(res.resource_id)
                    chosen.append(res)
        selected_by_op.append(chosen)

    # Interleave round-robin across operations so every endpoint gets covered early.
    interleaved: list[Resource] = []
    max_len = max((len(g) for g in selected_by_op), default=0)
    for idx in range(max_len):
        for group in selected_by_op:
            if idx < len(group):
                interleaved.append(group[idx])
    return interleaved


def _probe_zero_param_functions(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity: IdentityBinder,
    observer: EffectObserver,
    priors: NamePriors,
    queries: QueryCarrier | None = None,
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
            actor_query = queries.queries_for(op.key, actor.name) if queries is not None else {}
            for _ in range(2):
                if not client.budget.can_afford(1):
                    break
                seq += 1
                try:
                    obs = client.send(
                        Probe(
                            f"fn:{actor.name}:{seq}",
                            actor.name,
                            "GET",
                            op.path,
                            query=actor_query,
                            tag="function_probe",
                        )
                    )
                except (ProtectedOperationError, BudgetExhaustedError):
                    break
                if obs.error or (obs.status_code is not None and obs.status_code >= 500):
                    break

        # 2. Check anonymous access (NoAuth) on auth-required 0-param endpoints (and sample public endpoints)
        if not client.budget.can_afford(2):
            continue
        anon_query = queries.queries_for(op.key, "anonymous") if queries is not None else {}
        anon_obs = []
        for _ in range(2):
            seq += 1
            try:
                anon_obs.append(
                    client.send(
                        Probe(
                            f"fn:anon:{seq}",
                            "anonymous",
                            "GET",
                            op.path,
                            query=anon_query,
                            tag="anon_probe",
                        )
                    )
                )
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
    verified_identities: dict[str, Any] = {}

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
        pool = SeedPool()
        fixtures = FixtureManager(client=client, openapi=openapi, seed_pool=pool, queries=queries)
        runner = ExperimentRunner(
            client=client,
            identity=identity,
            fixtures=fixtures,
            observer=observer,
            queries=queries,
        )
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

            # Build structural graph status (zero live user data) for optional 1-call cached LLM proposer
            stems_map = pool.stems()
            seeded_collections = sorted({p for paths in stems_map.values() for p in paths})
            empty_collections: list[str] = []
            existing_edges: list[dict[str, str]] = []
            for op in openapi.operations_by_method("GET"):
                if op.path_params:
                    continue
                item_op = find_item_operation(openapi, op.path)
                if item_op is not None and not pool.for_operation(item_op.path):
                    empty_collections.append(op.path)
                for qp in op.query_params:
                    qname = str(qp.get("name", ""))
                    qstem = normalize_stem(qname)
                    if qstem in stems_map:
                        existing_edges.append(
                            {"consumer_op": op.key, "param_name": qname, "producer_path": stems_map[qstem][0]}
                        )

            proposals = llm.propose_from_structural_graph(
                openapi,
                seeded_collections=seeded_collections,
                empty_collections=empty_collections,
                existing_edges=existing_edges,
            )
            declared_channels = proposals.declared_channels
            if proposals.param_producers:
                fixtures.register_param_producers(proposals.param_producers)
                has_query_edges = any(p.param_in == "query" for p in proposals.param_producers)
                if has_query_edges and empty_collections:
                    harvest_query_scoped_collections(
                        client=client,
                        openapi=openapi,
                        seed_pool=pool,
                        queries=queries,
                        identity_binder=identity,
                        priors=priors,
                        param_producers=proposals.param_producers,
                        disposable=config.target.disposable,
                    )
            for op_key, sample_body in proposals.sample_payloads.items():
                fixtures.register_sample_payload(op_key, sample_body)

            for res in pool.all_resources():
                if res.collection_path and isinstance(res.body, dict):
                    fixtures.register_seed_template(res.collection_path, res.body)

            lifecycle_pairs = discover_lifecycle_pairs_from_spec(openapi, priors=priors)

            # Stage 3: Zero-param function probes + balanced 4-axis Evidence Grid
            cases.extend(
                _probe_zero_param_functions(
                    client=client,
                    openapi=openapi,
                    identity=identity,
                    observer=observer,
                    priors=priors,
                    queries=queries,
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
                allow_non_refusal_owner_field=config.grid.allow_non_refusal_owner_field,
            )

            balanced_resources = _select_balanced_resources(
                pool,
                max_per_operation=config.grid.max_seeds_per_operation,
                priors=priors,
            )

            # Pass 1: Cover READ, NoAuth, and P2 Cross-Channel Discovery across ALL operations first!
            for resource in balanced_resources:
                deadline.check()
                item_op = openapi.get("GET", resource.operation_path)
                req_auth = item_op.requires_auth if item_op else None

                if req_auth is True and budget.can_afford(3):
                    for ev in resolver.resolve_case(
                        resource=resource,
                        tester_name="anonymous",
                        action=Action.READ,
                        spec_requires_auth=req_auth,
                        declared_channels=declared_channels,
                    ):
                        cases.append(adjudicate_grid_evidence(ev))

                other_actors = [a for a in client.actors.values() if not a.anonymous and a.name != resource.owner]
                for tester in other_actors:
                    deadline.check()
                    if not budget.can_afford(3):
                        raise BudgetExhaustedError("Budget exhausted before next READ grid case")
                    for ev in resolver.resolve_case(
                        resource=resource,
                        tester_name=tester.name,
                        action=Action.READ,
                        spec_requires_auth=req_auth,
                        declared_channels=declared_channels,
                    ):
                        cases.append(adjudicate_grid_evidence(ev))

            # Pass 2: Cover multi-field WRITE, DELETE, POST sub-actions, and C4 Lifecycle round-robin!
            if config.target.disposable:
                tested_mutation_ops: set[tuple[str, str, str]] = set()
                for resource in balanced_resources:
                    if not resource.collection_path:
                        continue
                    item_op = openapi.get("GET", resource.operation_path)
                    req_auth = item_op.requires_auth if item_op else None
                    other_actors = [a for a in client.actors.values() if not a.anonymous and a.name != resource.owner]
                    write_method, write_mutations = executor.pick_write_mutations(
                        resource, max_fields=config.grid.max_write_fields
                    )
                    write_op = openapi.match_path(write_method, resource.item_path) if write_method else None
                    write_req_auth = write_op.requires_auth if write_op else req_auth
                    del_op = openapi.match_path("DELETE", resource.item_path)
                    del_req_auth = del_op.requires_auth if del_op else req_auth
                    post_actions = find_item_post_actions(openapi, resource.operation_path, priors=priors)

                    for tester in other_actors:
                        deadline.check()
                        if config.grid.enable_write_delete:
                            # Multi-field WRITE (once per (operation_path, owner, tester) to avoid wasting budget)
                            w_key = ("WRITE", resource.operation_path, f"{resource.owner}->{tester.name}")
                            if write_method and write_mutations and w_key not in tested_mutation_ops:
                                tested_mutation_ops.add(w_key)
                                for idx, changes in enumerate(write_mutations):
                                    if not budget.can_afford(15):
                                        raise BudgetExhaustedError("Budget exhausted before WRITE case")
                                    field_tag = next(iter(changes.keys()), f"f{idx}")
                                    for ev in resolver.resolve_case(
                                        resource=resource,
                                        tester_name=tester.name,
                                        action=Action.WRITE,
                                        spec_requires_auth=write_req_auth,
                                        declared_channels=declared_channels,
                                        write_changes=changes,
                                        write_method=write_method,
                                        case_suffix=field_tag if len(write_mutations) > 1 else "",
                                    ):
                                        cases.append(adjudicate_grid_evidence(ev))

                            # DELETE (once per (operation_path, owner, tester))
                            d_key = ("DELETE", resource.operation_path, f"{resource.owner}->{tester.name}")
                            if d_key not in tested_mutation_ops and del_op is not None:
                                if not budget.can_afford(15):
                                    raise BudgetExhaustedError("Budget exhausted before DELETE case")
                                tested_mutation_ops.add(d_key)
                                for ev in resolver.resolve_case(
                                    resource=resource,
                                    tester_name=tester.name,
                                    action=Action.DELETE,
                                    spec_requires_auth=del_req_auth,
                                    declared_channels=declared_channels,
                                ):
                                    cases.append(adjudicate_grid_evidence(ev))

                            # POST sub-actions (e.g. POST /api/items/{id}/archive)
                            for act_op in post_actions:
                                p_key = (act_op.key, resource.operation_path, f"{resource.owner}->{tester.name}")
                                if p_key in tested_mutation_ops:
                                    continue
                                if not budget.can_afford(15):
                                    raise BudgetExhaustedError("Budget exhausted before POST sub-action case")
                                tested_mutation_ops.add(p_key)
                                pa_ev = resolver.resolve_post_action_case(
                                    resource=resource,
                                    tester_name=tester.name,
                                    action_op=act_op,
                                    spec_requires_auth=act_op.requires_auth,
                                    declared_channels=declared_channels,
                                )
                                cases.append(adjudicate_grid_evidence(pa_ev))

                        # C4 Lifecycle revoke
                        lc_key = ("LIFECYCLE", resource.operation_path, f"{resource.owner}->{tester.name}")
                        if (
                            config.grid.enable_lifecycle_revoke
                            and resource.operation_path in lifecycle_pairs
                            and lc_key not in tested_mutation_ops
                        ):
                            if not budget.can_afford(10):
                                raise BudgetExhaustedError("Budget exhausted before lifecycle case")
                            tested_mutation_ops.add(lc_key)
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
        server_roles = {
            name: ident.server_role
            for name, ident in verified_identities.items()
            if ident.server_role
        }
        if config.global_oracles.role_lattice:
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
                server_roles=server_roles,
            ):
                cases.append(adjudicate_subject_exposure(event))

    # Stage 5: Verdict Scoring & Sanitized Output Persistence
    findings = group_findings(cases)
    ablation = ablation_summary(cases)
    metadata = {
        "target_base_url": config.target.base_url,
        "openapi_path": str(config.target.openapi),
        "operation_count": len(openapi.operations),
        "actor_count": len(config.actors),
        "seed_count": len(pool),
        "stopped_early": stopped_early,
        "finding_confidence_threshold": 60,
        "priors_enabled": config.priors.enable_name_priors,
        "allow_non_refusal_owner_field": config.grid.allow_non_refusal_owner_field,
        "llm_enabled": config.llm.enabled,
        "llm_provider": config.llm.provider if config.llm.enabled else None,
        "llm_model": config.llm.model if config.llm.enabled else None,
        "llm_calls": llm.calls_made,
        "llm_cache_hits": llm.cache_hits,
        "ablation_summary": ablation,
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
