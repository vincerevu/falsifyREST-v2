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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import RunConfig
from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixture_payloads import ProvisionedFixture
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import declared_channels_from_providers
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.channel_discovery import (
    ChannelDiscoveryContext,
    ChannelDiscoveryReport,
    ChannelScopedResolver,
    ScopedDeclaredChannel,
)
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.llm_proposer import LLMProposer
from falsifyrest.grounding.scope_flags import scope_flag_channels
from falsifyrest.grounding.seed_binding import capability_query_channels
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import global_config_operations, is_protected_operation
from falsifyrest.stages.anchor_seek import AnchorSeekReport, bracketed_operations, stage_anchor_seek
from falsifyrest.stages.coverage_cases import stage_anonymous_create_cases, stage_listing_read_cases
from falsifyrest.stages.cross_parent import (
    stage_cross_parent_and_fk_read,
)
from falsifyrest.stages.fk_injection import (
    stage_fk_injection,
)
from falsifyrest.stages.global_oracles import stage_global_oracles
from falsifyrest.stages.grounding import stage_grounding
from falsifyrest.stages.hypothesis_scheduler import hypothesis_coverage
from falsifyrest.stages.mutation_grid import (
    seed_private_owner_filter_fixtures,
    stage_mutation_grid,
)
from falsifyrest.stages.ownership import OwnershipReport, cleanup_synthesized, synthesize_ownership
from falsifyrest.stages.read_grid import stage_read_grid
from falsifyrest.stages.selection import (
    select_balanced_resources,
)
from falsifyrest.stages.zero_param import probe_zero_param_functions, readjudicate_noauth
from falsifyrest.substrate.budget import (
    BudgetExhaustedError,
    Deadline,
    DeadlineExpiredError,
    RequestBudget,
    SoftDeadline,
    SoftDeadlineReached,
)
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    CaseResult,
    Finding,
)
from falsifyrest.substrate.openapi import load_openapi
from falsifyrest.substrate.sanitizer import Sanitizer
from falsifyrest.verdict.adjudicator import downgrade_cross_route_reads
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



def declared_channel_key(channel: Any) -> tuple[str, str]:
    """Hashable identity of a declared channel; query values may be lists or dicts (e.g. from LLM proposals)."""
    return channel.path_template, json.dumps(channel.query, sort_keys=True, default=str)

def _write_seed_inventory(output_dir: Path, pool: SeedPool) -> Path:
    """Persist where each seed came from (ids, owners, paths; never bodies) for coverage diagnosis."""
    import json

    rows = [
        {
            "operation_path": r.operation_path,
            "item_path": r.item_path,
            "collection_path": r.collection_path,
            "resource_id": r.resource_id,
            "owner": r.owner,
            "parent_id": r.parent_id,
            "parent_path": r.parent_path,
            "state": pool.state_of(r),
            "tags": pool.tags_for(r),
        }
        for r in pool.all_resources()
    ]
    path = Path(output_dir) / "seeds.json"
    path.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return path


def _write_request_log(output_dir: Path, ledger: list[Any], sanitizer: Sanitizer) -> Path:
    """Persist one line per request (actor, method, path, status, tag, body head); never headers or tokens."""
    import json

    path = Path(output_dir) / "requests.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for obs in ledger:
            p = obs.probe
            row = {
                "id": p.probe_id,
                "actor": p.actor,
                "method": p.method,
                "path": p.path,
                "query": p.query or None,
                "body": p.body if p.body is not None else None,
                "tag": p.tag,
                "op": obs.operation_key,
                "status": obs.status_code,
                "resp": (obs.body_text or "")[:2000],
            }
            fh.write(sanitizer.sanitize_text(json.dumps(row, ensure_ascii=False, default=str)) + "\n")
    return path


def _is_global_config(openapi: Any, keys: frozenset[str], method: str, path: str) -> bool:
    if not keys:
        return False
    op = openapi.match_path(method, path)
    return op is not None and op.key in keys


_STOPPED = {"SOFT_DEADLINE": "soft_deadline", "DEADLINE_EXPIRED": "hard_deadline", "BUDGET_EXHAUSTED": "budget"}


def _stop_counts(cases: list[CaseResult], budget: RequestBudget, deadline: Deadline) -> dict[str, Any]:
    """What the scan had collected when its grid passes stopped."""
    return {"cases": len(cases), "requests": budget.used, "elapsed_seconds": round(deadline.elapsed_seconds(), 3)}


def run_scan(
    config: RunConfig,
    *,
    transport: httpx.BaseTransport | None = None,
    llm_transport: httpx.BaseTransport | None = None,
) -> ScanSummary:
    """Execute the complete 5-stage falsifyREST v2 scan and persist sanitized outputs."""
    openapi = load_openapi(config.target.openapi, trust_security=config.target.spec_authoritative)
    budget = RequestBudget(limit=config.budget.max_requests)
    deadline = Deadline(timeout_seconds=config.budget.timeout_seconds)
    # Graceful deadline: the grid stages stop at the soft limit, the post-grid stages keep the hard one.
    graceful = config.grid.graceful_deadline
    grid_deadline: Deadline = (
        SoftDeadline.of(deadline, config.grid.soft_deadline_fraction) if graceful else deadline
    )
    stopped_at: dict[str, Any] | None = None
    interrupted: list[str] = []
    # Side-effect safeguard: singleton/global configuration operations are never sent.
    global_config = global_config_operations(openapi.operations) if config.grid.safe_global_config else frozenset()
    sanitizer = Sanitizer(config.collect_secrets())
    priors = NamePriors(enabled=config.priors.enable_name_priors)
    observer = EffectObserver(
        sub_read_content=config.grid.deep_grounding, sub_read_owner_control=config.grid.sub_read_content
    )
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
        is_protected=lambda m, p: is_protected_operation(m, p, explicit_protected=config.safety.protected_operations)
        or _is_global_config(openapi, global_config, m, p),
        transport=transport,
    ) as client:
        identity = IdentityBinder(client=client, openapi=openapi, priors=priors)
        pool = SeedPool()
        fixtures = FixtureManager(
            client=client, openapi=openapi, seed_pool=pool, queries=queries, deep_payloads=config.grid.deep_grounding,
            deep_action_bodies=config.grid.deep_action_bodies,
        )
        runner = ExperimentRunner(
            client=client,
            identity=identity,
            fixtures=fixtures,
            observer=observer,
            queries=queries,
        )
        llm = LLMProposer(config.llm, transport=llm_transport)

        temp_seed_fixtures: list[ProvisionedFixture] = []
        ownership_fixtures: list[ProvisionedFixture] = []
        ownership_report = OwnershipReport(skipped="not_run")
        evidence_sink: dict[int, Any] | None = {} if config.grid.anchor_seeking else None
        noauth_evidence: dict[str, Any] | None = {} if config.grid.fp_noauth_observed_refusal else None
        anchor_report = AnchorSeekReport(enabled=False)
        pre_grid_spent = 0
        executor: CellExecutor | None = None
        channel_report = ChannelDiscoveryReport()
        channel_discovery_on = False
        coverage_channels: list[str] = []
        try:
            verified_identities, declared_channels, lifecycle_pairs = stage_grounding(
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
                probe_zero_param_functions(
                    client=client,
                    openapi=openapi,
                    identity=identity,
                    observer=observer,
                    priors=priors,
                    queries=queries,
                    seed_pool=pool,
                    fixtures=fixtures,
                    disposable=config.target.disposable,
                    ids_by_collection=config.grid.fp_ids_by_collection,
                    same_query=config.grid.fp_noauth_same_query,
                    default_security_prior=config.grid.fp_default_security_prior,
                    noauth_evidence=noauth_evidence,
                )
            )

            # Pre-grid synthesis stages spend before the grid passes start; the pass caps below are shifted by what
            # they spent, so synthesis never starves the read or mutation pass (any later pre-grid synthesis stage
            # belongs between this mark and ``pre_grid_spent``).
            pre_grid_mark = budget.used
            if config.grid.ownership_budget_share > 0:
                ownership_report, ownership_fixtures = synthesize_ownership(
                    client=client,
                    openapi=openapi,
                    pool=pool,
                    fixtures=fixtures,
                    priors=priors,
                    budget=budget,
                    deadline=grid_deadline,
                    protected=tuple(config.safety.protected_operations),
                    budget_share=config.grid.ownership_budget_share,
                    disposable=config.target.disposable,
                    state_synthesis=config.grid.state_synthesis,
                    max_states=config.grid.ownership_max_states,
                    sharing=config.grid.sharing_synthesis,
                    identity=identity,
                )

            # Channel discovery: seed objects found in other operations' recorded responses become read channels.
            if config.grid.channel_discovery:
                channel_discovery_on = True
                discovery = ChannelDiscoveryContext(ledger=client.ledger, pool=pool, openapi=openapi)
                found = declared_channels_from_providers(discovery, only=("object_fingerprint",))
                known = {declared_channel_key(d) for d in declared_channels}
                declared_channels = [
                    *declared_channels,
                    *(d for d in found if declared_channel_key(d) not in known),
                ]
                channel_report = discovery.report or channel_report

            # Coverage extensions: capability-token query channels and scope-widening flag channels (passive).
            extra_channels: list[Any] = []
            if config.grid.seed_value_binding:
                extra_channels += capability_query_channels(openapi, pool)
            if config.grid.scope_flag_channels:
                extra_channels += scope_flag_channels(client.ledger, pool, openapi)
            if extra_channels:
                known = {declared_channel_key(d) for d in declared_channels}
                added = [d for d in extra_channels if declared_channel_key(d) not in known]
                declared_channels = [*declared_channels, *added]
                coverage_channels = [d.name for d in added]

            pre_grid_spent = budget.used - pre_grid_mark
            executor = CellExecutor(
                client=client,
                openapi=openapi,
                runner=runner,
                fixtures=fixtures,
                identity=identity,
                priors=priors,
                observer=observer,
                disposable=config.target.disposable,
                anchor_same_object=config.grid.fp_anchor_same_object,
                dedicated_fixtures=config.grid.safe_dedicated_fixtures,
                scope_flags=config.grid.scope_flag_channels,
                revoke_grants=config.grid.safe_revoke_grants,
            )
            if config.target.disposable:
                temp_seed_fixtures = seed_private_owner_filter_fixtures(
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
            if any(isinstance(d, ScopedDeclaredChannel) for d in declared_channels):
                resolver = ChannelScopedResolver(resolver)  # discovered channels reach only the types they carry
            balanced_resources = select_balanced_resources(
                pool,
                max_per_operation=config.grid.max_seeds_per_operation,
                priors=priors,
                scatter=config.grid.coverage_first,
                deep=config.grid.deep_grounding,
            )
            for tfx in temp_seed_fixtures:
                if tfx.resource not in balanced_resources:
                    balanced_resources.append(tfx.resource)

            if config.grid.coverage_first:
                # Operations without a seed (collection reads, creates) get one anonymous case before the seeded passes.
                stage_listing_read_cases(
                    client=client,
                    openapi=openapi,
                    budget=budget,
                    deadline=grid_deadline,
                    identity=identity,
                    priors=priors,
                    pool=pool,
                    resolver=resolver,
                    declared_channels=declared_channels,
                    cases=cases,
                )
                if config.target.disposable:
                    stage_anonymous_create_cases(
                        client=client,
                        openapi=openapi,
                        budget=budget,
                        deadline=grid_deadline,
                        priors=priors,
                        fixtures=fixtures,
                        protected=list(config.safety.protected_operations),
                        cases=cases,
                    )

            # The read pass gets at least a quarter of the budget from where it starts: earlier stages (function
            # probes, fixtures) can spend the whole absolute 45% and leave the later-sorted operations unmeasured.
            pass1_req_cap = (
                max(int(budget.limit * 0.45), min(budget.used + int(budget.limit * 0.25), int(budget.limit * 0.6)))
                + pre_grid_spent
                if config.target.disposable
                else None
            )
            pass1_time_cap = (
                deadline.timeout_seconds * 0.45
                if config.target.disposable and deadline.timeout_seconds is not None
                else None
            )
            stage_read_grid(
                balanced_resources=balanced_resources,
                client=client,
                openapi=openapi,
                budget=budget,
                deadline=grid_deadline,
                queries=queries,
                priors=priors,
                resolver=resolver,
                declared_channels=declared_channels,
                cases=cases,
                pass1_request_cap=pass1_req_cap,
                pass1_time_cap=pass1_time_cap,
                pool=pool,
                breadth_first=config.grid.coverage_first,
                child_collections=config.grid.deep_grounding,
                hypothesis_scheduling=config.grid.hypothesis_scheduling,
                evidence_sink=evidence_sink,
            )
            if config.target.disposable:
                mutation_req_cap = (
                    min(budget.limit, int(budget.limit * 0.78) + pre_grid_spent)
                    if config.grid.enable_write_delete
                    else None
                )
                stage_mutation_grid(
                    config=config,
                    balanced_resources=balanced_resources,
                    client=client,
                    openapi=openapi,
                    budget=budget,
                    deadline=grid_deadline,
                    pool=pool,
                    identity=identity,
                    priors=priors,
                    executor=executor,
                    resolver=resolver,
                    declared_channels=declared_channels,
                    lifecycle_pairs=lifecycle_pairs,
                    cases=cases,
                    mutation_request_cap=mutation_req_cap,
                    evidence_sink=evidence_sink,
                )
                if config.grid.enable_write_delete:
                    stage_fk_injection(
                        client=client,
                        openapi=openapi,
                        budget=budget,
                        deadline=grid_deadline,
                        pool=pool,
                        fixtures=fixtures,
                        runner=runner,
                        executor=executor,
                        priors=priors,
                        verified_identities=verified_identities,
                        cases=cases,
                        deep=config.grid.deep_grounding,
                        typed_fallback=config.grid.fp_stage_object_identity,
                    )
            stage_cross_parent_and_fk_read(
                client=client,
                openapi=openapi,
                budget=budget,
                deadline=grid_deadline,
                pool=pool,
                executor=executor,
                priors=priors,
                cases=cases,
                reference_ids=config.grid.deep_grounding,
                multi_level=config.grid.deep_grounding,
                owner_filters=config.grid.owner_filters,
                object_identity=config.grid.fp_stage_object_identity,
            )
        except BudgetExhaustedError:
            stopped_early = "BUDGET_EXHAUSTED"
            stopped_at = _stop_counts(cases, budget, deadline)
        except SoftDeadlineReached:
            stopped_early = "SOFT_DEADLINE"
            stopped_at = _stop_counts(cases, budget, deadline)
        except DeadlineExpiredError:
            stopped_early = "DEADLINE_EXPIRED"
            stopped_at = _stop_counts(cases, budget, deadline)
        finally:
            try:
                for tfx in temp_seed_fixtures:
                    fixtures.cleanup(tfx)
                cleanup_synthesized(fixtures, ownership_fixtures, ownership_report)
            except (BudgetExhaustedError, DeadlineExpiredError):
                if not graceful:
                    raise
                interrupted.append("cleanup")

        try:
            if evidence_sink is not None and executor is not None:
                anchor_report = stage_anchor_seek(
                    client=client,
                    openapi=openapi,
                    pool=pool,
                    executor=executor,
                    budget=budget,
                    deadline=deadline,
                    cases=cases,
                    evidence=evidence_sink,
                    budget_share=config.grid.anchor_budget_share,
                    not_found_proof=config.grid.fp_not_found_needs_existence,
                )
        except (BudgetExhaustedError, DeadlineExpiredError):
            if not graceful:
                raise
            interrupted.append("anchor_seek")

        if noauth_evidence is not None:
            # M3: decided once every anonymous request of the run is recorded.
            readjudicate_noauth(
                cases, noauth_evidence, openapi=openapi, observations=client.ledger, actors=client.actors
            )

        stage_global_oracles(
            config=config,
            client=client,
            verified_identities=verified_identities,
            cases=cases,
            seeds=pool.all_resources(),
        )
        if config.grid.fp_cross_route_reads_suspected:
            cases[:] = downgrade_cross_route_reads(cases)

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
        "ownership_matrix": ownership_report.to_dict(),
        "channel_discovery": channel_report.to_dict() if channel_discovery_on else {"enabled": False},
        **(
            {"coverage_channels": coverage_channels}
            if config.grid.seed_value_binding or config.grid.scope_flag_channels
            else {}
        ),
        "grounding": {"binding_fields": dict(pool.binding_fields), "bound_queries": dict(pool.bound_queries)},
        "pre_grid_spent": pre_grid_spent,
        "hypothesis_coverage": hypothesis_coverage(cases, client.actors),
        "anchor_seeking": {
            **anchor_report.to_dict(),
            "bracketing": bracketed_operations(client.ledger, actors=client.actors, pool=pool),
        },
    }
    if config.grid.safe_global_config:
        metadata["never_probed_global_config"] = sorted(global_config)
    if config.grid.safe_revoke_grants:
        metadata["grant_cleanup"] = _grant_cleanup_counts(cases)
    if graceful:
        metadata["stopped"] = _STOPPED.get(stopped_early or "")
        metadata["deadline_control"] = {
            "graceful": True,
            "soft_fraction": config.grid.soft_deadline_fraction,
            "soft_seconds": getattr(grid_deadline, "soft_seconds", None),
            "stopped_at": stopped_at,
            "cases_final": len(cases),
            "interrupted_stages": interrupted,
            # Evidence collected before a hard stop is kept; the marker says the run did not reach its own end.
            "partial": stopped_early == "DEADLINE_EXPIRED" or bool(interrupted),
        }
    output_paths = write_run_outputs(
        output_dir=config.output_dir,
        cases=cases,
        findings=findings,
        sanitizer=sanitizer,
        metadata=metadata,
    )
    output_paths["seeds.json"] = _write_seed_inventory(config.output_dir, pool)
    output_paths["requests.jsonl"] = _write_request_log(config.output_dir, client.ledger, sanitizer)
    return ScanSummary(
        output_paths=output_paths,
        cases=cases,
        findings=findings,
        budget_summary=budget.summary(),
        deadline_summary=deadline.summary(),
        seed_count=len(pool),
        stopped_early=stopped_early,
    )


_GRANT_CLEANUP_TAGS = ("grant_revoked", "grant_revoke_failed", "grant_revoke_no_route")


def _grant_cleanup_counts(cases: list[CaseResult]) -> dict[str, int]:
    """Shared-parent cases per grant-cleanup outcome (``grid.safe_revoke_grants``), from their evidence tags."""
    counts = dict.fromkeys(_GRANT_CLEANUP_TAGS, 0)
    for case in cases:
        tags = (case.measurements or {}).get("evidence") or ()
        for tag in _GRANT_CLEANUP_TAGS:
            if tag in tags:
                counts[tag] += 1
    return counts
