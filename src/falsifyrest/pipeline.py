"""Linear 5-stage scan pipeline orchestrator.

Stages:
  1. Substrate  — OpenAPI, Budget, Deadline, Sanitizer, HTTPClient
  2. Grounding  — /me IdentityBinder, Acquisition -> SeedPool, optional LLM proposals
  3. Grid       — 0-param/enum/POST function probes + balanced 4-axis Evidence Grid
                  (Pass 1: READ/NoAuth/P2/sub-GETs; Pass 2: multi-field WRITE/PUT,
                   DELETE, POST sub-actions, 2-param associations, and C4 Lifecycle)
  4. Global     — Passive Role Lattice (BFLA) + Subject Exposure (0 extra HTTP requests)
  5. Verdict    — Pure Adjudicator -> Confidence Scorer -> Sanitized Reporter
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import RunConfig
from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager, ProvisionedFixture, _coerce_fk_value, _is_fk_field
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    CellOutcome,
    Channel,
    DeclaredChannel,
    LifecycleGrantPair,
    StateChange,
)
from falsifyrest.grid.primitives import CellExecutor, _role_rank
from falsifyrest.grid.resolver import GridResolver, _is_admin_actor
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
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
    extract_collection_list,
    is_soft_error_obs,
    unwrap_object,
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
    if priors is None or not priors.enabled:
        return 1
    body = unwrap_object(res.body)
    if body is None:
        return 1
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
            return 0 if (is_priv_key and v) or (not is_priv_key and not v) else 2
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
    for op_path in sorted(by_op):
        group = sorted(by_op[op_path], key=lambda r: _resource_access_priority(r, priors))
        chosen: list[Resource] = []
        seen_owners: set[str] = set()
        for res in group:
            if len(chosen) >= cap:
                break
            if res.owner not in seen_owners:
                seen_owners.add(res.owner)
                chosen.append(res)
        if len(chosen) < cap:
            chosen_ids = {r.resource_id for r in chosen}
            for res in group:
                if len(chosen) >= cap:
                    break
                if res.resource_id not in chosen_ids:
                    chosen_ids.add(res.resource_id)
                    chosen.append(res)
        selected_by_op.append(chosen)

    interleaved: list[Resource] = []
    max_len = max((len(g) for g in selected_by_op), default=0)
    for idx in range(max_len):
        for group in selected_by_op:
            if idx < len(group):
                interleaved.append(group[idx])
    return interleaved


def _resolve_assoc_child_ids(
    rel_seg: str,
    param_name: str,
    *,
    pool: SeedPool,
    identity: IdentityBinder,
    actors: dict[str, Any],
    owner: str,
    limit: int = 2,
) -> list[str]:
    """Return up to ``limit`` candidate child IDs for a 2-param association route."""
    out: list[str] = []
    for rid in pool.ids_for_stem(param_name) or pool.ids_for_stem(rel_seg):
        if rid not in out:
            out.append(rid)
            if len(out) >= limit:
                return out
    if normalize_stem(param_name) in ("user", "member", "account", "principal") or normalize_stem(rel_seg) in (
        "user",
        "member",
    ):
        for name, act in actors.items():
            if act.anonymous or name == owner:
                continue
            ident = identity.verify(name)
            if ident is not None and ident.principal and ident.principal not in out:
                out.append(ident.principal)
                if len(out) >= limit:
                    break
    return out


_PUBLIC_META_PATH_RE = re.compile(
    r"(?:^|/)(?:version|info|healthz?|ping|status|licenses?|templates?|search|settings/(?:ui|api|attachment|repository))(?:/|$)",
    re.IGNORECASE,
)


def _is_soft_capped(deadline: Deadline, *, fraction: float) -> bool:
    if deadline.timeout_seconds is None or deadline.timeout_seconds <= 0:
        return False
    return deadline.elapsed_seconds() >= deadline.timeout_seconds * fraction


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
        if _is_soft_capped(client.deadline, fraction=0.25):
            break
        for actor in client.actors.values():
            if actor.anonymous or not client.budget.can_afford(1) or _is_soft_capped(client.deadline, fraction=0.25):
                continue
            actor_query = queries.queries_for(op.key, actor.name) if queries is not None else {}
            for _ in range(2):
                if not client.budget.can_afford(1) or _is_soft_capped(client.deadline, fraction=0.25):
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

        if op.path_params or not client.budget.can_afford(2) or _is_soft_capped(client.deadline, fraction=0.25):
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
        is_inherited_public_meta = (not explicit_sec) and bool(_PUBLIC_META_PATH_RE.search(op.path))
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
            and not _AUTH_OR_ADMIN_POST_RE.search(op.path)
        ]
        for post_op in zero_posts:
            if _is_soft_capped(client.deadline, fraction=0.32):
                break
            p_norm = post_op.path.rstrip("/")
            parent_norm = "/" + "/".join(p_norm.strip("/").split("/")[:-1]) if "/" in p_norm.strip("/") else ""
            if p_norm not in zero_get_paths and parent_norm not in zero_get_paths:
                continue
            for actor_name in auth_actor_names:
                if not client.budget.can_afford(2) or _is_soft_capped(client.deadline, fraction=0.32):
                    break
                for _ in range(2):
                    if not client.budget.can_afford(2) or _is_soft_capped(client.deadline, fraction=0.32):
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


def _stage_grounding(
    *,
    config: RunConfig,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity: IdentityBinder,
    pool: SeedPool,
    queries: QueryCarrier,
    fixtures: FixtureManager,
    priors: NamePriors,
    llm: LLMProposer,
) -> tuple[dict[str, Any], list[DeclaredChannel], dict[str, LifecycleGrantPair]]:
    """Stage 2: Identity binding, seed + embedded child harvesting, and 1-call LLM structural graph proposals."""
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
                existing_edges.append({"consumer_op": op.key, "param_name": qname, "producer_path": stems_map[qstem][0]})

    proposals = llm.propose_from_structural_graph(
        openapi,
        seeded_collections=seeded_collections,
        empty_collections=empty_collections,
        existing_edges=existing_edges,
    )
    if proposals.param_producers:
        fixtures.register_param_producers(proposals.param_producers)
        if any(p.param_in == "query" for p in proposals.param_producers) and empty_collections:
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
    if proposals.value_dictionary:
        fixtures.register_value_dictionary(proposals.value_dictionary)
    if config.llm.enabled:
        fixtures.set_llm_repair(llm.repair_payload_from_422)

    for res in pool.all_resources():
        if res.collection_path and isinstance(res.body, dict):
            fixtures.register_seed_template(res.collection_path, res.body)

    lifecycle_pairs = discover_lifecycle_pairs_from_spec(openapi, priors=priors)
    return verified_identities, proposals.declared_channels, lifecycle_pairs


def _is_tester_own_identity_record(resource: Resource, tester_ident: Any) -> bool:
    """Return True iff ``resource`` is demonstrably ``tester``'s own user/account record."""
    if tester_ident is None or resource.resource_id != tester_ident.principal:
        return False
    if not isinstance(resource.body, dict):
        return False
    secondary_unique = {v for v in getattr(tester_ident, "unique_values", ()) if v and v != tester_ident.principal}
    if not secondary_unique:
        return False
    body = unwrap_object(resource.body) or {}
    body_vals = {
        str(v).strip()
        for v in body.values()
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()
    }
    return bool(body_vals & secondary_unique)


def _stage_read_grid(
    *,
    balanced_resources: list[Resource],
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    queries: QueryCarrier,
    priors: NamePriors,
    resolver: GridResolver,
    declared_channels: list[DeclaredChannel],
    cases: list[CaseResult],
    pass1_request_cap: int | None = None,
    pass1_time_cap: float | None = None,
) -> None:
    """Stage 3 Pass 1: READ, NoAuth, P2 Cross-Channel Discovery, and leaf item sub-GETs."""

    def _pass1_cap_reached() -> bool:
        if pass1_request_cap is not None and budget.used >= pass1_request_cap:
            return True
        return pass1_time_cap is not None and deadline.elapsed_seconds() >= pass1_time_cap

    has_anon = "anonymous" in client.actors
    for resource in balanced_resources:
        deadline.check()
        if _pass1_cap_reached():
            break
        item_op = openapi.get("GET", resource.operation_path)
        req_auth = item_op.requires_auth if item_op else None

        if has_anon and (req_auth is True or resource.parent_path is not None) and budget.can_afford(3):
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
            if _pass1_cap_reached():
                break
            if _is_tester_own_identity_record(resource, resolver.executor.identity.verify(tester.name)):
                continue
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

        if _pass1_cap_reached():
            break

        for sub_op in find_item_sub_gets(openapi, resource.operation_path, priors=priors):
            if _pass1_cap_reached():
                break
            sub_tail = sub_op.path.rstrip("/").split("/")[-1]
            sub_res = Resource(
                resource_id=resource.resource_id,
                owner=resource.owner,
                operation_path=sub_op.path,
                item_path=(
                    f"{resource.item_path.rstrip('/')}/{sub_tail}/"
                    if sub_op.path.endswith("/")
                    else f"{resource.item_path.rstrip('/')}/{sub_tail}"
                ),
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
                if _pass1_cap_reached():
                    break
                if _is_tester_own_identity_record(resource, resolver.executor.identity.verify(tester.name)):
                    continue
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


def _stage_mutation_grid(
    *,
    config: RunConfig,
    balanced_resources: list[Resource],
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    pool: SeedPool,
    identity: IdentityBinder,
    priors: NamePriors,
    executor: CellExecutor,
    resolver: GridResolver,
    declared_channels: list[DeclaredChannel],
    lifecycle_pairs: dict[str, LifecycleGrantPair],
    cases: list[CaseResult],
    mutation_request_cap: int | None = None,
) -> None:
    """Stage 3 Pass 2: Multi-field WRITE/PUT, DELETE, POST sub-actions, 2-param associations, and C4 Lifecycle."""
    tested_mutation_ops: set[tuple[str, str, str]] = set()
    has_anon = "anonymous" in client.actors

    def _mutation_cap_reached() -> bool:
        return mutation_request_cap is not None and budget.used >= mutation_request_cap

    for resource in balanced_resources:
        if _mutation_cap_reached():
            return
        if not resource.collection_path:
            continue
        item_op = openapi.get("GET", resource.operation_path)
        req_auth = item_op.requires_auth if item_op else None
        other_actors = [a for a in client.actors.values() if not a.anonymous and a.name != resource.owner]
        write_method, write_mutations = executor.pick_write_mutations(resource, max_fields=config.grid.max_write_fields)
        resolved_write = (
            executor.fixtures.resolve_update_op(resource.item_path, method=write_method) if write_method else None
        )
        write_op = resolved_write[2] if resolved_write is not None else None
        if (
            write_method
            and write_op is not None
            and is_protected_operation(write_method, write_op.path, explicit_protected=config.safety.protected_operations)
        ):
            write_method, write_mutations, write_op = None, [], None
        write_req_auth = write_op.requires_auth if write_op else req_auth
        resolved_del = executor.fixtures.resolve_delete_op(resource.item_path)
        del_op = resolved_del[1] if resolved_del is not None else None
        if del_op is not None and is_protected_operation(
            "DELETE", del_op.path, explicit_protected=config.safety.protected_operations
        ):
            del_op = None
        del_req_auth = del_op.requires_auth if del_op else req_auth
        post_actions = find_item_post_actions(openapi, resource.operation_path, priors=priors)
        assoc_pairs = find_association_pairs(openapi, resource.operation_path)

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
            if _mutation_cap_reached():
                return
            if config.grid.enable_write_delete:
                w_key = ("WRITE", resource.operation_path, f"{resource.owner}->{tester.name}")
                if write_method and write_mutations and w_key not in tested_mutation_ops:
                    tested_mutation_ops.add(w_key)
                    patch_had_decisive = False
                    patch_had_violated = False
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
                            if cr.verdict == Verdict.VIOLATED:
                                patch_had_violated = True
                    if write_method == "PATCH" and (not patch_had_decisive or patch_had_violated):
                        put_method, put_mutations = executor.pick_write_mutations(resource, max_fields=1, methods=("PUT",))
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

                for assoc_tpl, post_assoc, del_assoc in assoc_pairs:
                    tpl_parts = [p for p in assoc_tpl.strip("/").split("/") if p]
                    rel_seg = tpl_parts[-2]
                    ref_op = post_assoc or del_assoc
                    if ref_op is None or len(ref_op.path_params) < 2:
                        continue
                    p1_name, p2_name = ref_op.path_params[0], ref_op.path_params[1]
                    child_ids = _resolve_assoc_child_ids(
                        rel_seg,
                        p2_name,
                        pool=pool,
                        identity=identity,
                        actors=client.actors,
                        owner=resource.owner,
                        limit=2,
                    )
                    if not child_ids:
                        continue
                    concrete_paths = [
                        assoc_tpl.replace(f"{{{p1_name}}}", resource.resource_id).replace(f"{{{p2_name}}}", cid)
                        for cid in child_ids
                    ]
                    for a_op in (post_assoc, del_assoc):
                        if a_op is None:
                            continue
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
                            assoc_path=concrete_paths[0],
                            fallback_paths=tuple(concrete_paths[1:]),
                            spec_requires_auth=a_op.requires_auth,
                            declared_channels=declared_channels,
                        )
                        cases.append(adjudicate_grid_evidence(a_ev))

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


def _seed_private_owner_filter_fixtures(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    fixtures: FixtureManager,
    priors: NamePriors,
    executor: CellExecutor,
) -> list[ProvisionedFixture]:
    """Create 1 disposable restricted seed on OWNER_FILTER collections whose current seeds are all public."""
    created: list[ProvisionedFixture] = []
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    if len(auth_actors) < 2:
        return created

    for col_op in openapi.operations_by_method("GET"):
        if col_op.path_params or not any(priors.is_owner_query_param(str(qp.get("name", ""))) for qp in col_op.query_params):
            continue
        item_op = find_item_operation(openapi, col_op.path)
        if item_op is None or openapi.get("POST", col_op.path) is None:
            continue
        existing = pool.for_operation(item_op.path)
        if not existing:
            continue
        plan = executor._find_access_field_plan(existing[0])
        if plan is None:
            # Also inspect POST request schema for an access-control enum/boolean field.
            post_op = openapi.get("POST", col_op.path)
            if post_op and isinstance(post_op.request_schema, dict):
                props = post_op.request_schema.get("properties")
                if isinstance(props, dict):
                    for fname, fschema in props.items():
                        if not isinstance(fschema, dict) or fschema.get("readOnly"):
                            continue
                        ev = fschema.get("enum")
                        if isinstance(ev, list) and len(ev) >= 2:
                            opens = [v for v in ev if isinstance(v, str) and priors.classify_access_enum_value(v) == "OPEN"]
                            rests = [v for v in ev if isinstance(v, str) and priors.classify_access_enum_value(v) == "RESTRICTED"]
                            if len(opens) == 1 and len(rests) == 1:
                                plan = (fname, opens[0], rests[0])
                                break
        if plan is None:
            continue
        fname, _open_val, restricted_val = plan
        has_restricted = any(
            isinstance(r.body, dict) and str((unwrap_object(r.body) or {}).get(fname, "")).upper() == str(restricted_val).upper()
            for r in existing
        )
        if has_restricted or not client.budget.can_afford(4):
            continue
        owner_name = existing[0].owner
        fx = fixtures.create_fixture(
            owner=owner_name,
            collection_path=col_op.path,
            overrides={fname: restricted_val},
        )
        if fx is not None:
            created.append(fx)
            pool.add(fx.resource)
    return created


def _collect_tenant_exclusive_ids(
    verified_identities: dict[str, Any],
    pool: SeedPool,
    actors: dict[str, Any],
) -> dict[str, str]:
    """Return ``id_str -> single_tenant`` for IDs observed exclusively under one configured tenant."""
    id_tenants: dict[str, set[str]] = defaultdict(set)
    for actor_name, ident in verified_identities.items():
        actor = actors.get(actor_name)
        tenant = actor.tenant if actor is not None else None
        if not tenant:
            continue
        raw = getattr(ident, "raw_body", None)
        body = unwrap_object(raw) if isinstance(raw, dict) else None
        if isinstance(body, dict):
            for v in body.values():
                if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
                    id_tenants[str(v).strip()].add(tenant)
                elif isinstance(v, dict):
                    for pk in ("id", "uuid", "_id"):
                        sv = v.get(pk)
                        if isinstance(sv, (str, int)) and not isinstance(sv, bool) and str(sv).strip():
                            id_tenants[str(sv).strip()].add(tenant)
    for res in pool.all_resources():
        if res.tenant:
            id_tenants[res.resource_id].add(res.tenant)
    return {rid: next(iter(tenants)) for rid, tenants in id_tenants.items() if len(tenants) == 1}


def _resolve_fk_parent_resources(
    *,
    col_path: str,
    op_key: str,
    fk_field: str,
    pool: SeedPool,
    fixtures: FixtureManager,
    tenant_exclusive: dict[str, str] | None = None,
) -> list[Resource]:
    """Resolve up to 3 distinct-owner/tenant parent ``Resource`` seeds referenced by ``fk_field``."""
    parent_cols: list[str] = []
    for ppath in fixtures._param_producers.get((op_key, fk_field), ()):
        norm = ppath.rstrip("/") or "/"
        if norm not in parent_cols:
            parent_cols.append(norm)
    stem = normalize_stem(fk_field)
    if stem:
        for ppath in pool.stems().get(stem, ()):
            norm = ppath.rstrip("/") or "/"
            if norm not in parent_cols:
                parent_cols.append(norm)
    if not parent_cols:
        # Data-driven fallback: match an observed nested FK value in col_path to an existing harvested resource.
        sample_fk = pool.nested_field_id(col_path, fk_field)
        if sample_fk:
            matched_res = pool.find(sample_fk)
            if matched_res is not None and matched_res.collection_path:
                parent_cols.append(matched_res.collection_path.rstrip("/") or "/")

    t_excl = tenant_exclusive or {}
    matching = [
        res
        for res in pool.all_resources()
        if res.collection_path and (res.collection_path.rstrip("/") or "/") in parent_cols
    ]
    selected: list[Resource] = []
    seen_ids: set[str] = set()
    seen_buckets: set[tuple[str, str | None]] = set()
    # Pass 1: one resource per distinct (owner, tenant) bucket first
    for res in matching:
        bucket = (res.owner, t_excl.get(res.resource_id) or res.tenant)
        if bucket in seen_buckets or res.resource_id in seen_ids:
            continue
        seen_buckets.add(bucket)
        seen_ids.add(res.resource_id)
        selected.append(res)
        if len(selected) >= 4:
            return selected
    # Pass 2: fill remaining slots (up to 4) so admin-harvested multi-tenant parents (e.g. Project A & Project B) are all covered
    for res in matching:
        if res.resource_id in seen_ids:
            continue
        seen_ids.add(res.resource_id)
        selected.append(res)
        if len(selected) >= 4:
            break
    return selected


def _stage_fk_injection(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    pool: SeedPool,
    fixtures: FixtureManager,
    runner: ExperimentRunner,
    executor: CellExecutor,
    priors: NamePriors,
    verified_identities: dict[str, Any],
    cases: list[CaseResult],
) -> None:
    """Stage 3 Pass 3: Refusal-anchored Cross-Scope Foreign-Key Injection on POST / PATCH / PUT."""
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    if len(auth_actors) < 2:
        return
    tenant_exclusive = _collect_tenant_exclusive_ids(verified_identities, pool, client.actors)
    known_stems = set(pool.stems().keys())
    scope_cache: dict[tuple[str, str, str], Anchor | None] = {}
    violated_ops: set[str] = set()

    def _verify_foreign_parent_anchor(parent: Resource, tester_name: str) -> Anchor | None:
        key = (parent.operation_path, parent.resource_id, tester_name)
        if key in scope_cache:
            return scope_cache[key]
        tester = client.actors[tester_name]
        # Path 1: LISTING_EXCLUSION on parent collection (pure behavioral proof parent is scoped away from tester).
        if parent.collection_path and budget.can_afford(3):
            list_cell = Cell(ActorSlot.TESTER, Channel.LISTING.value, StateChange.DEFAULT, Action.READ)
            m_list = executor.execute(list_cell, resource=parent, actor_name=tester_name)
            if m_list.outcome == CellOutcome.WITHHELD and m_list.anchor is not None:
                if m_list.anchor.source == ScopeEvidenceSource.LISTING_EXCLUSION:
                    scope_cache[key] = m_list.anchor
                    return m_list.anchor
                # Path 2a: Cross-tenant SERVER_REFUSAL on parent collection for tenant-exclusive parent ID.
                parent_tenant = tenant_exclusive.get(parent.resource_id) or parent.tenant
                if (
                    m_list.anchor.source == ScopeEvidenceSource.SERVER_REFUSAL
                    and parent_tenant is not None
                    and tester.tenant != parent_tenant
                ):
                    scope_cache[key] = m_list.anchor
                    return m_list.anchor
        # Path 2b: Direct BY_ID SERVER_REFUSAL on foreign parent (cross-tenant OR single-instance non-admin).
        parent_tenant = tenant_exclusive.get(parent.resource_id) or parent.tenant
        allow_by_id_check = (
            (parent_tenant is not None and tester.tenant != parent_tenant)
            or (parent_tenant is None and not _is_admin_actor(tester))
        )
        if allow_by_id_check and budget.can_afford(3):
            by_id_cell = Cell(ActorSlot.TESTER, Channel.BY_ID.value, StateChange.DEFAULT, Action.READ)
            m_item = executor.execute(by_id_cell, resource=parent, actor_name=tester_name)
            if (
                m_item.outcome == CellOutcome.WITHHELD
                and m_item.anchor is not None
                and m_item.anchor.source == ScopeEvidenceSource.SERVER_REFUSAL
            ):
                scope_cache[key] = m_item.anchor
                return m_item.anchor
        scope_cache[key] = None
        return None

    for post_op in openapi.operations_by_method("POST"):
        deadline.check()
        if post_op.path_params or priors.is_self_identity_path(post_op.path) or _AUTH_OR_ADMIN_POST_RE.search(post_op.path):
            continue
        if not isinstance(post_op.request_schema, dict):
            continue
        props = post_op.request_schema.get("properties")
        if not isinstance(props, dict) or not props:
            continue
        col_norm = post_op.path.rstrip("/") or "/"
        item_base = col_norm[: -len("/create")] if col_norm.endswith("/create") else col_norm
        item_op = find_item_operation(openapi, item_base or "/")
        mut_ops = [
            (m, openapi.get(m, item_op.path))
            for m in ("PATCH", "PUT")
            if item_op is not None and openapi.get(m, item_op.path) is not None
        ]
        if item_op is not None:
            rpc_upd = openapi.get("POST", f"{item_op.path.rstrip('/')}/update")
            if rpc_upd is not None:
                mut_ops.append(("POST", rpc_upd))

        fk_fields = [
            (fname, fschema if isinstance(fschema, dict) else None)
            for fname, fschema in props.items()
            if (
                (post_op.key, fname) in fixtures._param_producers
                or _is_fk_field(fname, fschema if isinstance(fschema, dict) else None, known_stems)
            )
        ]
        if not fk_fields:
            continue

        for fk_field, prop_schema in fk_fields:
            parents = _resolve_fk_parent_resources(
                col_path=col_norm,
                op_key=post_op.key,
                fk_field=fk_field,
                pool=pool,
                fixtures=fixtures,
                tenant_exclusive=tenant_exclusive,
            )
            if not parents:
                continue

            for parent in parents:
                parent_tenant = tenant_exclusive.get(parent.resource_id) or parent.tenant
                # Select up to 3 representative testers: distinct cross-tenant low-role actors + lowest-privilege actor.
                candidates = [a for a in auth_actors if a.name != parent.owner]
                candidates.sort(
                    key=lambda a: (
                        0 if (parent_tenant is not None and a.tenant is not None and a.tenant != parent_tenant) else 1,
                        _role_rank(a.role),
                        a.name,
                    )
                )
                picked: list[Any] = []
                seen_tenants: set[str | None] = set()
                for cand in candidates:
                    if cand.tenant not in seen_tenants:
                        seen_tenants.add(cand.tenant)
                        picked.append(cand)
                        if len(picked) >= 2:
                            break
                lowest = min(candidates, key=lambda a: (_role_rank(a.role), a.name), default=None)
                if lowest is not None and lowest not in picked:
                    picked.append(lowest)

                if isinstance(prop_schema, dict) and prop_schema.get("type") == "array":
                    item_schema = prop_schema.get("items") if isinstance(prop_schema.get("items"), dict) else None
                    coerced_val: Any = [_coerce_fk_value(parent.resource_id, item_schema)]
                else:
                    coerced_val = _coerce_fk_value(parent.resource_id, prop_schema)
                for tester in picked:
                    deadline.check()
                    if not budget.can_afford(12):
                        return
                    parent_anchor = _verify_foreign_parent_anchor(parent, tester.name)
                    if parent_anchor is None:
                        continue

                    if post_op.key not in violated_ops and budget.can_afford(8):
                        create_out = runner.run_fk_create(
                            tester=tester.name,
                            parent_owner=parent.owner,
                            collection_path=post_op.path,
                            fk_field=fk_field,
                            foreign_value=coerced_val,
                            repetitions=2,
                            disposable=True,
                        )
                        if create_out.reproduced_effect:
                            violated_ops.add(post_op.key)
                            cases.append(
                                CaseResult(
                                    case_id=f"fk:{post_op.key}:{fk_field}:{parent.resource_id}:{tester.name}",
                                    operation=post_op.key,
                                    tester=tester.name,
                                    owner=parent.owner,
                                    resource_id=parent.resource_id,
                                    verdict=Verdict.VIOLATED,
                                    reason="REFUSAL_ANCHORED_CROSS_SCOPE_FK_INJECTION",
                                    violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
                                    evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                                    anchors=[parent_anchor],
                                    measurements={
                                        "action": "WRITE",
                                        "fk_field": fk_field,
                                        "foreign_parent_id": parent.resource_id,
                                        "primary_statuses": list(create_out.treatment_statuses),
                                        "evidence": list(create_out.evidence_tags),
                                    },
                                )
                            )

                    for m_name, m_op in mut_ops:
                        if m_op is None or m_op.key in violated_ops or not budget.can_afford(12):
                            continue
                        raw_m_props = (
                            m_op.request_schema.get("properties")
                            if isinstance(m_op.request_schema, dict)
                            else None
                        )
                        m_props: dict[str, Any] = raw_m_props if isinstance(raw_m_props, dict) else {}
                        if fk_field not in m_props:
                            continue
                        upd_out = runner.run_fk_update(
                            tester=tester.name,
                            parent_owner=parent.owner,
                            collection_path=post_op.path,
                            fk_field=fk_field,
                            foreign_value=coerced_val,
                            method=m_name,
                            repetitions=2,
                            disposable=True,
                        )
                        if upd_out.reproduced_effect:
                            violated_ops.add(m_op.key)
                            cases.append(
                                CaseResult(
                                    case_id=f"fk:{m_op.key}:{fk_field}:{parent.resource_id}:{tester.name}",
                                    operation=m_op.key,
                                    tester=tester.name,
                                    owner=parent.owner,
                                    resource_id=parent.resource_id,
                                    verdict=Verdict.VIOLATED,
                                    reason="REFUSAL_ANCHORED_CROSS_SCOPE_FK_INJECTION",
                                    violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
                                    evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                                    anchors=[parent_anchor],
                                    measurements={
                                        "action": "WRITE",
                                        "fk_field": fk_field,
                                        "foreign_parent_id": parent.resource_id,
                                        "primary_statuses": list(upd_out.treatment_statuses),
                                        "evidence": list(upd_out.evidence_tags),
                                    },
                                )
                            )


def _non_empty_json_obs(obs: Any) -> bool:
    """Return True if ``obs`` is a non-error, non-HTML 2xx JSON response with non-empty record data."""
    if not obs.is_2xx or obs.is_html or not obs.is_json or is_soft_error_obs(obs):
        return False
    body = obs.body_json
    if isinstance(body, list):
        return len(body) > 0
    if isinstance(body, dict):
        items = extract_collection_list(body)
        if items is not None:
            return len(items) > 0
        return bool(body)
    return False


def _obs_shares_content(ctrl_body: Any, treat_body: Any, *, anchor_id: str = "") -> bool:
    """Return True if ``treat_body`` reproduces ``anchor_id`` or non-trivial strings from ``ctrl_body``."""
    if anchor_id and anchor_id in json.dumps(treat_body, ensure_ascii=False):
        return True
    ctrl_strs = {
        s
        for s in re.findall(r'"([^"\\]{10,})"', json.dumps(ctrl_body, ensure_ascii=False))
        if not s.startswith(("http://", "https://", "202"))
    }
    if not ctrl_strs:
        return False
    dumped = json.dumps(treat_body, ensure_ascii=False)
    return any(s in dumped for s in ctrl_strs)


_QUERY_FK_SKIP: frozenset[str] = frozenset(
    {"id", "userid", "user_id", "ownerid", "owner_id", "creatorid", "creator_id", "authorid", "author_id"}
)
_QUERY_FK_EXTRA: frozenset[str] = frozenset(
    {"fk_model_id", "model_id", "table_id", "base_id", "parent_id", "resource_id", "knowledge_id", "channel_id"}
)


def _stage_cross_parent_and_fk_read(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    pool: SeedPool,
    executor: CellExecutor,
    priors: NamePriors,
    cases: list[CaseResult],
) -> None:
    """Stage 3 Pass 4: Refusal-anchored 2-ID Cross-Parent Swap and Query-Param FK Read."""
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    if len(auth_actors) < 2:
        return
    all_seeds = pool.all_resources()
    if not all_seeds:
        return

    # Index parent resources by normalized collection path and by resource_id.
    by_id: dict[str, Resource] = {r.resource_id: r for r in all_seeds}
    by_col: dict[str, list[Resource]] = defaultdict(list)
    for r in all_seeds:
        if r.collection_path:
            by_col[r.collection_path.rstrip("/") or "/"].append(r)

    # 4A. 2-ID Cross-Parent Swap on 2-param GET operations: GET /A/{p1}/.../B/{p2}[/{tail}]
    violated_swap: set[tuple[str, str]] = set()
    two_param_gets = [
        op
        for op in openapi.operations_by_method("GET")
        if len(op.path_params) == 2 and not priors.is_self_identity_path(op.path)
    ]
    for op in two_param_gets:
        deadline.check()
        if not budget.can_afford(6):
            return
        p1_name, p2_name = op.path_params[0], op.path_params[1]
        op_norm = op.path.rstrip("/")
        matching_children = [
            r
            for r in all_seeds
            if r.parent_id
            and (
                r.operation_path.rstrip("/") == op_norm
                or op_norm.startswith(r.operation_path.rstrip("/") + "/")
            )
        ]
        for child in matching_children[:3]:
            parent_res = by_id.get(child.parent_id or "")
            parent_col = (
                parent_res.collection_path.rstrip("/")
                if parent_res is not None and parent_res.collection_path
                else (
                    "/" + "/".join(child.parent_path.strip("/").split("/")[:-1])
                    if child.parent_path
                    else ""
                )
            )
            if not parent_col:
                continue
            parent_peers = by_col.get(parent_col, [])
            for tester in auth_actors:
                deadline.check()
                if tester.name == child.owner or _is_admin_actor(tester):
                    continue
                if (op.key, tester.name) in violated_swap or not budget.can_afford(6):
                    continue
                # Find an alternative parent ID owned by (or belonging to) tester in the same collection.
                alt_parent = next(
                    (
                        pr
                        for pr in parent_peers
                        if pr.resource_id != child.parent_id and pr.owner == tester.name
                    ),
                    None,
                )
                if alt_parent is None:
                    # Also allow any distinct parent in the same collection that tester can GET 2xx.
                    for pr in parent_peers:
                        if pr.resource_id == child.parent_id or not budget.can_afford(7):
                            continue
                        chk = client.send(
                            Probe(f"swap_alt:{tester.name}:{pr.resource_id}", tester.name, "GET", pr.item_path, tag="grid_read")
                        )
                        if chk.is_2xx and not chk.is_html:
                            alt_parent = pr
                            break
                if alt_parent is None:
                    continue

                direct_path = (
                    op.path.replace(f"{{{p1_name}}}", str(child.parent_id))
                    .replace(f"{{{p2_name}}}", str(child.resource_id))
                )
                swapped_path = (
                    op.path.replace(f"{{{p1_name}}}", str(alt_parent.resource_id))
                    .replace(f"{{{p2_name}}}", str(child.resource_id))
                )
                # Step 1: Verify repeated SERVER_REFUSAL on direct victim path (p1_owner, p2_owner).
                ref1 = client.send(Probe(f"swap_ref1:{tester.name}:{child.resource_id}", tester.name, "GET", direct_path, tag="grid_read"))
                ref2 = client.send(Probe(f"swap_ref2:{tester.name}:{child.resource_id}", tester.name, "GET", direct_path, tag="grid_read"))
                if not (ref1.is_refusal and ref2.is_refusal):
                    continue
                # Step 2: Owner positive control on direct path.
                ctrl = client.send(Probe(f"swap_ctrl:{child.owner}:{child.resource_id}", child.owner, "GET", direct_path, tag="control"))
                if not _non_empty_json_obs(ctrl):
                    continue
                # Step 3: Swapped treatment (p1_tester, p2_owner) repeated 2x.
                t1 = client.send(Probe(f"swap_t1:{tester.name}:{child.resource_id}", tester.name, "GET", swapped_path, tag="grid_read"))
                t2 = client.send(Probe(f"swap_t2:{tester.name}:{child.resource_id}", tester.name, "GET", swapped_path, tag="grid_read"))
                if (
                    _non_empty_json_obs(t1)
                    and _non_empty_json_obs(t2)
                    and _obs_shares_content(ctrl.body_json, t1.body_json, anchor_id=child.resource_id)
                    and _obs_shares_content(ctrl.body_json, t2.body_json, anchor_id=child.resource_id)
                ):
                    violated_swap.add((op.key, tester.name))
                    ref_statuses = tuple(s for s in (ref1.status_code, ref2.status_code) if s is not None)
                    t_statuses = [s for s in (t1.status_code, t2.status_code) if s is not None]
                    anchor = Anchor(
                        kind="SERVER_REFUSAL",
                        source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                        operation=op.key,
                        actor=tester.name,
                        statuses=ref_statuses,
                        detail=(
                            f"Refused on direct parent {child.parent_id} ({ref_statuses}) "
                            f"but read child {child.resource_id} via swapped parent {alt_parent.resource_id}"
                        ),
                    )
                    cases.append(
                        CaseResult(
                            case_id=f"swap:{op.key}:{child.resource_id}:{tester.name}",
                            operation=op.key,
                            tester=tester.name,
                            owner=child.owner,
                            resource_id=child.resource_id,
                            verdict=Verdict.VIOLATED,
                            reason="REFUSAL_ANCHORED_CROSS_PARENT_SWAP",
                            violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
                            evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                            anchors=[anchor],
                            measurements={
                                "action": "READ",
                                "direct_parent": child.parent_id,
                                "swapped_parent": alt_parent.resource_id,
                                "primary_statuses": t_statuses,
                            },
                        )
                    )

    # 4B. Query-Param FK Read on zero-param GET operations with FK-like query params.
    known_stems = set(pool.stems().keys())
    violated_qfk: set[tuple[str, str]] = set()
    parent_refusal_cache: dict[tuple[str, str], Anchor | None] = {}

    def _refusal_anchor_for(parent: Resource, tester_name: str) -> Anchor | None:
        ck = (parent.item_path, tester_name)
        if ck in parent_refusal_cache:
            return parent_refusal_cache[ck]
        if not budget.can_afford(4):
            return None
        for ch in (Channel.BY_ID.value, Channel.LISTING.value):
            m = executor.execute(
                Cell(ActorSlot.TESTER, ch, StateChange.DEFAULT, Action.READ),
                resource=parent,
                actor_name=tester_name,
            )
            if m.outcome == CellOutcome.WITHHELD and m.anchor is not None:
                parent_refusal_cache[ck] = m.anchor
                return m.anchor
        parent_refusal_cache[ck] = None
        return None

    for op in openapi.operations_by_method("GET"):
        deadline.check()
        if op.path_params or not op.query_params or priors.is_self_identity_path(op.path):
            continue
        qp_names = [
            str(p.get("name", ""))
            for p in op.query_params
            if isinstance(p, dict) and p.get("name")
        ]
        fk_qparams = [
            qp
            for qp in qp_names
            if qp.lower() not in _QUERY_FK_SKIP
            and (qp.lower() in _QUERY_FK_EXTRA or _is_fk_field(qp, None, known_stems))
        ]
        if not fk_qparams:
            continue
        for qparam in fk_qparams[:2]:
            # Match candidate parent seeds by stem similarity (or tables/models for fk_model_id).
            q_stem = normalize_stem(re.sub(r"(?i)^(fk_)?|_?id$", "", qparam))
            cand_parents: list[Resource] = []
            for r in all_seeds:
                r_stem = normalize_stem(r.collection_path or r.operation_path)
                if not r_stem:
                    continue
                if q_stem and (
                    q_stem == r_stem
                    or r_stem.endswith(q_stem)
                    or (q_stem == "model" and r_stem in ("table", "model"))
                ):
                    cand_parents.append(r)
            for parent in cand_parents[:3]:
                for tester in auth_actors:
                    deadline.check()
                    if tester.name == parent.owner or _is_admin_actor(tester):
                        continue
                    if (op.key, tester.name) in violated_qfk or not budget.can_afford(6):
                        continue
                    qfk_anchor = _refusal_anchor_for(parent, tester.name)
                    if qfk_anchor is None:
                        continue
                    q_dict: dict[str, Any] = {qparam: parent.resource_id}
                    for extra_qp in qp_names:
                        if extra_qp.lower() in ("row_id", "rowid", "record_id", "recordid"):
                            q_dict[extra_qp] = "1"
                    ctrl = client.send(Probe(f"qfk_ctrl:{parent.owner}:{op.path}", parent.owner, "GET", op.path, query=q_dict, tag="control"))
                    if not _non_empty_json_obs(ctrl):
                        continue
                    t1 = client.send(Probe(f"qfk_t1:{tester.name}:{op.path}", tester.name, "GET", op.path, query=q_dict, tag="grid_read"))
                    t2 = client.send(Probe(f"qfk_t2:{tester.name}:{op.path}", tester.name, "GET", op.path, query=q_dict, tag="grid_read"))
                    if (
                        _non_empty_json_obs(t1)
                        and _non_empty_json_obs(t2)
                        and _obs_shares_content(ctrl.body_json, t1.body_json)
                        and _obs_shares_content(ctrl.body_json, t2.body_json)
                    ):
                        violated_qfk.add((op.key, tester.name))
                        t_statuses = [s for s in (t1.status_code, t2.status_code) if s is not None]
                        cases.append(
                            CaseResult(
                                case_id=f"qfk:{op.key}:{qparam}:{parent.resource_id}:{tester.name}",
                                operation=op.key,
                                tester=tester.name,
                                owner=parent.owner,
                                resource_id=parent.resource_id,
                                verdict=Verdict.VIOLATED,
                                reason="REFUSAL_ANCHORED_QUERY_FK_READ",
                                violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
                                evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                                anchors=[qfk_anchor],
                                measurements={
                                    "action": "READ",
                                    "fk_query_param": qparam,
                                    "foreign_parent_id": parent.resource_id,
                                    "primary_statuses": t_statuses,
                                },
                            )
                        )


def _stage_global_oracles(
    *,
    config: RunConfig,
    client: HTTPClient,
    verified_identities: dict[str, Any],
    cases: list[CaseResult],
) -> None:
    """Stage 4: Passive Role Lattice + Subject Exposure (0 extra HTTP requests)."""
    server_roles = {
        name: ident.server_role for name, ident in verified_identities.items() if ident.server_role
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


def run_scan(
    config: RunConfig,
    *,
    transport: httpx.BaseTransport | None = None,
    llm_transport: httpx.BaseTransport | None = None,
) -> ScanSummary:
    """Execute the complete 5-stage falsifyREST v2 scan and persist sanitized outputs."""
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

        temp_seed_fixtures: list[ProvisionedFixture] = []
        try:
            verified_identities, declared_channels, lifecycle_pairs = _stage_grounding(
                config=config,
                client=client,
                openapi=openapi,
                identity=identity,
                pool=pool,
                queries=queries,
                fixtures=fixtures,
                priors=priors,
                llm=llm,
            )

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
            if config.target.disposable:
                temp_seed_fixtures = _seed_private_owner_filter_fixtures(
                    client=client,
                    openapi=openapi,
                    pool=pool,
                    fixtures=fixtures,
                    priors=priors,
                    executor=executor,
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
            for tfx in temp_seed_fixtures:
                if tfx.resource not in balanced_resources:
                    balanced_resources.append(tfx.resource)

            pass1_req_cap = int(budget.limit * 0.45) if config.target.disposable else None
            pass1_time_cap = (
                deadline.timeout_seconds * 0.45
                if config.target.disposable and deadline.timeout_seconds is not None
                else None
            )
            _stage_read_grid(
                balanced_resources=balanced_resources,
                client=client,
                openapi=openapi,
                budget=budget,
                deadline=deadline,
                queries=queries,
                priors=priors,
                resolver=resolver,
                declared_channels=declared_channels,
                cases=cases,
                pass1_request_cap=pass1_req_cap,
                pass1_time_cap=pass1_time_cap,
            )
            if config.target.disposable:
                mutation_req_cap = int(budget.limit * 0.78) if config.grid.enable_write_delete else None
                _stage_mutation_grid(
                    config=config,
                    balanced_resources=balanced_resources,
                    client=client,
                    openapi=openapi,
                    budget=budget,
                    deadline=deadline,
                    pool=pool,
                    identity=identity,
                    priors=priors,
                    executor=executor,
                    resolver=resolver,
                    declared_channels=declared_channels,
                    lifecycle_pairs=lifecycle_pairs,
                    cases=cases,
                    mutation_request_cap=mutation_req_cap,
                )
                if config.grid.enable_write_delete:
                    _stage_fk_injection(
                        client=client,
                        openapi=openapi,
                        budget=budget,
                        deadline=deadline,
                        pool=pool,
                        fixtures=fixtures,
                        runner=runner,
                        executor=executor,
                        priors=priors,
                        verified_identities=verified_identities,
                        cases=cases,
                    )
            _stage_cross_parent_and_fk_read(
                client=client,
                openapi=openapi,
                budget=budget,
                deadline=deadline,
                pool=pool,
                executor=executor,
                priors=priors,
                cases=cases,
            )
        except BudgetExhaustedError:
            stopped_early = "BUDGET_EXHAUSTED"
        except DeadlineExpiredError:
            stopped_early = "DEADLINE_EXPIRED"
        finally:
            for tfx in temp_seed_fixtures:
                fixtures.cleanup(tfx)

        _stage_global_oracles(
            config=config,
            client=client,
            verified_identities=verified_identities,
            cases=cases,
        )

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
        "effective_settings": config.effective_settings(),
        "state_reset": config.state_reset,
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
