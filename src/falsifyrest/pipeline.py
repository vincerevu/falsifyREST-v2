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

import re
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
    find_association_pairs,
    find_item_operation,
    find_item_post_actions,
    find_item_sub_gets,
    harvest_embedded_children,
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

_AUTH_OR_ADMIN_POST_RE = re.compile(
    r"(?i)/(login|logout|auth|signin|signup|register|token|refresh|password|reset|verify|me|self|oauth)(/|$)"
)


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


def _resolve_assoc_child_id(
    rel_seg: str,
    param_name: str,
    *,
    pool: SeedPool,
    identity: IdentityBinder,
    actors: dict[str, Any],
    owner: str,
) -> str | None:
    ids = pool.ids_for_stem(param_name) or pool.ids_for_stem(rel_seg)
    if ids:
        return ids[0]
    if normalize_stem(param_name) in ("user", "member", "account", "principal") or normalize_stem(rel_seg) in (
        "user",
        "member",
    ):
        for name, act in actors.items():
            if act.anonymous or name == owner:
                continue
            ident = identity.verify(name)
            if ident is not None and ident.principal:
                return ident.principal
    return None


def _probe_zero_param_functions(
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
        if not op.path_params
        and op.path != self_path
        and not priors.is_self_identity_path(op.path)
    ]
    zero_get_paths = {op.path.rstrip("/") for op in zero_gets}

    # Build list of (op, concrete_path) to probe: all 0-param GETs + 1-param static-suffix GETs with enum/observed values
    get_targets: list[tuple[Any, str]] = [(op, op.path) for op in zero_gets]
    for op in openapi.operations_by_method("GET"):
        if len(op.path_params) != 1 or priors.is_self_identity_path(op.path):
            continue
        parts = [p for p in op.path.strip("/").split("/") if p]
        # Only static-suffix child routes like /base/{param}/subpath (never item routes /base/{id})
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
                            concrete_path,
                            query=actor_query,
                            tag="function_probe",
                        )
                    )
                except (ProtectedOperationError, BudgetExhaustedError):
                    break
                if obs.error or (obs.status_code is not None and obs.status_code >= 500):
                    break

        # 2. Check anonymous access (NoAuth) on auth-required 0-param endpoints (and sample public endpoints)
        if op.path_params or not client.budget.can_afford(2):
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
                            concrete_path,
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

    # 3. Safe 0-param POST function probes (disposable targets only, with immediate DELETE cleanup)
    if disposable and fixtures is not None:
        auth_actor_names = [a.name for a in client.actors.values() if not a.anonymous]
        zero_posts = [
            op
            for op in openapi.operations_by_method("POST")
            if not op.path_params
            and not priors.is_self_identity_path(op.path)
            and not _AUTH_OR_ADMIN_POST_RE.search(op.path)
        ]
        for post_op in zero_posts:
            p_norm = post_op.path.rstrip("/")
            parent_norm = "/" + "/".join(p_norm.strip("/").split("/")[:-1]) if "/" in p_norm.strip("/") else ""
            # Only probe POSTs anchored to a known 0-param GET collection (direct or 1-segment child)
            if p_norm not in zero_get_paths and parent_norm not in zero_get_paths:
                continue
            for actor_name in auth_actor_names:
                if not client.budget.can_afford(2):
                    break
                for _ in range(2):
                    if not client.budget.can_afford(2):
                        break
                    obs = fixtures.probe_zero_param_post(
                        actor=actor_name,
                        post_op=post_op,
                        cleanup_actors=auth_actor_names,
                    )
                    if obs is None or obs.error or obs.status_code in (400, 404, 405, 422) or (
                        obs.status_code is not None and obs.status_code >= 500
                    ):
                        break
                    if isinstance(obs.body_json, dict) and (
                        str(obs.body_json.get("status", "")).lower() == "error"
                        or obs.body_json.get("success") is False
                    ):
                        break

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
            harvest_embedded_children(
                client=client,
                openapi=openapi,
                seed_pool=pool,
                queries=queries,
                priors=priors,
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
                    added = harvest_query_scoped_collections(
                        client=client,
                        openapi=openapi,
                        seed_pool=pool,
                        queries=queries,
                        identity_binder=identity,
                        priors=priors,
                        param_producers=proposals.param_producers,
                        disposable=config.target.disposable,
                    )
                    if added > 0:
                        harvest_embedded_children(
                            client=client,
                            openapi=openapi,
                            seed_pool=pool,
                            queries=queries,
                            priors=priors,
                        )
            for op_key, sample_body in proposals.sample_payloads.items():
                fixtures.register_sample_payload(op_key, sample_body)

            for res in pool.all_resources():
                if res.collection_path and isinstance(res.body, dict):
                    fixtures.register_seed_template(res.collection_path, res.body)

            lifecycle_pairs = discover_lifecycle_pairs_from_spec(openapi, priors=priors)

            # Stage 3: Zero-param & enum function probes + balanced 4-axis Evidence Grid
            cases.extend(
                _probe_zero_param_functions(
                    client=client,
                    openapi=openapi,
                    identity=identity,
                    observer=observer,
                    priors=priors,
                    queries=queries,
                    seed_pool=pool,
                    fixtures=fixtures,
                    disposable=config.target.disposable,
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

                # Also cover leaf item sub-GETs (e.g. GET /v1/runs/{id}/related)
                for sub_op in find_item_sub_gets(openapi, resource.operation_path, priors=priors):
                    sub_tail = sub_op.path.rstrip("/").split("/")[-1]
                    sub_res = Resource(
                        resource_id=resource.resource_id,
                        owner=resource.owner,
                        operation_path=sub_op.path,
                        item_path=f"{resource.item_path.rstrip('/')}/{sub_tail}",
                        collection_path=resource.collection_path,
                        parent_id=resource.resource_id,
                        parent_path=resource.item_path,
                        tenant=resource.tenant,
                        body=resource.body,
                    )
                    parent_q = queries.queries_for(f"GET {resource.operation_path}", resource.owner)
                    if parent_q:
                        queries.record(sub_op.key, resource.owner, parent_q)
                    for tester in other_actors:
                        deadline.check()
                        if not budget.can_afford(3):
                            raise BudgetExhaustedError("Budget exhausted before sub-GET READ case")
                        tester_q = queries.queries_for(f"GET {resource.operation_path}", tester.name)
                        if tester_q:
                            queries.record(sub_op.key, tester.name, tester_q)
                        for ev in resolver.resolve_case(
                            resource=sub_res,
                            tester_name=tester.name,
                            action=Action.READ,
                            spec_requires_auth=sub_op.requires_auth,
                            declared_channels=declared_channels,
                        ):
                            cases.append(adjudicate_grid_evidence(ev))

            # Pass 2: Cover multi-field WRITE, DELETE, POST sub-actions, 2-param associations, and C4 Lifecycle!
            if config.target.disposable:
                tested_mutation_ops: set[tuple[str, str, str]] = set()
                has_anon = "anonymous" in client.actors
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
                    assoc_pairs = find_association_pairs(openapi, resource.operation_path)

                    # Anonymous DELETE check (once per operation_path) to catch unauthenticated destructive access
                    if has_anon and config.grid.enable_write_delete and del_op is not None:
                        ad_key = ("DELETE_ANON", resource.operation_path, "anonymous")
                        if ad_key not in tested_mutation_ops and budget.can_afford(15):
                            tested_mutation_ops.add(ad_key)
                            for ev in resolver.resolve_case(
                                resource=resource,
                                tester_name="anonymous",
                                action=Action.DELETE,
                                spec_requires_auth=del_req_auth,
                                declared_channels=declared_channels,
                            ):
                                cases.append(adjudicate_grid_evidence(ev))

                    for tester in other_actors:
                        deadline.check()
                        if config.grid.enable_write_delete:
                            # Multi-field WRITE (once per (operation_path, owner, tester); fallback to PUT if PATCH fails control)
                            w_key = ("WRITE", resource.operation_path, f"{resource.owner}->{tester.name}")
                            if write_method and write_mutations and w_key not in tested_mutation_ops:
                                tested_mutation_ops.add(w_key)
                                patch_had_decisive = False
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
                                        cr = adjudicate_grid_evidence(ev)
                                        cases.append(cr)
                                        if cr.verdict in (Verdict.VIOLATED, Verdict.SUPPORTED):
                                            patch_had_decisive = True
                                if write_method == "PATCH" and not patch_had_decisive:
                                    put_method, put_mutations = executor.pick_write_mutations(
                                        resource, max_fields=1, methods=("PUT",)
                                    )
                                    if put_method == "PUT" and put_mutations and budget.can_afford(15):
                                        put_op = openapi.match_path("PUT", resource.item_path)
                                        put_req_auth = put_op.requires_auth if put_op else req_auth
                                        for ev in resolver.resolve_case(
                                            resource=resource,
                                            tester_name=tester.name,
                                            action=Action.WRITE,
                                            spec_requires_auth=put_req_auth,
                                            declared_channels=declared_channels,
                                            write_changes=put_mutations[0],
                                            write_method="PUT",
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

                            # 2-param association routes (e.g. POST/DELETE /api/teams/{id}/members/{userId})
                            for assoc_tpl, post_assoc, del_assoc in assoc_pairs:
                                tpl_parts = [p for p in assoc_tpl.strip("/").split("/") if p]
                                rel_seg = tpl_parts[-2]
                                p1_name = (post_assoc or del_assoc).path_params[0]  # type: ignore[union-attr]
                                p2_name = (post_assoc or del_assoc).path_params[1]  # type: ignore[union-attr]
                                child_id = _resolve_assoc_child_id(
                                    rel_seg,
                                    p2_name,
                                    pool=pool,
                                    identity=identity,
                                    actors=client.actors,
                                    owner=resource.owner,
                                )
                                if not child_id:
                                    continue
                                concrete_assoc = assoc_tpl.replace(f"{{{p1_name}}}", resource.resource_id).replace(
                                    f"{{{p2_name}}}", child_id
                                )
                                for a_op in (post_assoc, del_assoc):
                                    if a_op is None:
                                        continue
                                    # Key by concrete parent resource_id so multiple parent seeds (e.g. Team 1 & Team 2) are tested
                                    a_key = (a_op.key, resource.resource_id, tester.name)
                                    if a_key in tested_mutation_ops:
                                        continue
                                    if not budget.can_afford(12):
                                        raise BudgetExhaustedError("Budget exhausted before association case")
                                    tested_mutation_ops.add(a_key)
                                    a_ev = resolver.resolve_association_case(
                                        parent_resource=resource,
                                        tester_name=tester.name,
                                        assoc_op=a_op,
                                        assoc_path=concrete_assoc,
                                        spec_requires_auth=a_op.requires_auth,
                                        declared_channels=declared_channels,
                                    )
                                    cases.append(adjudicate_grid_evidence(a_ev))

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
        "llm_last_error": llm.last_error,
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
