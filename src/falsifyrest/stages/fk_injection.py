"""Cross-scope foreign-key injection cases on create and update operations."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixture_payloads import coerce_fk_value, is_fk_field
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    CellOutcome,
    Channel,
    StateChange,
)
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.primitives_support import role_rank
from falsifyrest.grid.resolver_support import is_admin_actor
from falsifyrest.grounding.routes import find_item_operation
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import (
    AUTH_FLOW_PATH_RE,
)
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    EvidenceTier,
    Resource,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
    unwrap_object,
)
from falsifyrest.substrate.openapi import OpenAPISpec


def collect_tenant_exclusive_ids(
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


def resolve_fk_parent_resources(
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


def stage_fk_injection(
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
    tenant_exclusive = collect_tenant_exclusive_ids(verified_identities, pool, client.actors)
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
            or (parent_tenant is None and not is_admin_actor(tester))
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
        if post_op.path_params or priors.is_self_identity_path(post_op.path) or AUTH_FLOW_PATH_RE.search(post_op.path):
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
                or is_fk_field(fname, fschema if isinstance(fschema, dict) else None, known_stems)
            )
        ]
        if not fk_fields:
            continue

        for fk_field, prop_schema in fk_fields:
            parents = resolve_fk_parent_resources(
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
                        role_rank(a.role),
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
                lowest = min(candidates, key=lambda a: (role_rank(a.role), a.name), default=None)
                if lowest is not None and lowest not in picked:
                    picked.append(lowest)

                if isinstance(prop_schema, dict) and prop_schema.get("type") == "array":
                    item_schema = prop_schema.get("items") if isinstance(prop_schema.get("items"), dict) else None
                    coerced_val: Any = [coerce_fk_value(parent.resource_id, item_schema)]
                else:
                    coerced_val = coerce_fk_value(parent.resource_id, prop_schema)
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
