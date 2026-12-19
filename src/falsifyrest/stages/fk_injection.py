"""Cross-scope foreign-key injection cases on create and update operations."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixture_payloads import coerce_fk_value, id_shaped, is_fk_field, typed_reference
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
from falsifyrest.stages.fk_targets import (
    FkTarget,
    file_path_targets,
    nested_fk_targets,
    nested_override,
    set_leaf,
)
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    Resource,
    ScopeEvidenceSource,
    unwrap_object,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import StageProbeEvidence, adjudicate_stage_probe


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


def stems_related(field_stem: str, collection_stem: str) -> bool:
    """A field stem names a collection when one stem ends with the other (``normalize_stem`` drops separators:
    ``listitem`` names ``shoppinglistitem``; ``ownerteam`` names ``team``). Stems under three letters name nothing."""
    if len(field_stem) < 3 or len(collection_stem) < 3:
        return False
    return collection_stem.endswith(field_stem) or field_stem.endswith(collection_stem)


def resolve_fk_parent_resources(
    *,
    col_path: str,
    op_key: str,
    fk_field: str,
    pool: SeedPool,
    fixtures: FixtureManager,
    tenant_exclusive: dict[str, str] | None = None,
    typed_fallback: bool = False,
) -> list[Resource]:
    """Resolve up to 3 distinct-owner/tenant parent ``Resource`` seeds referenced by ``fk_field``.

    With ``typed_fallback`` (``fp_stage_object_identity``) the data-driven fallback matches the observed id only in a
    collection whose stem fits the field's (``list_item`` -> ``/shopping-list-item/``) or in the referencing collection
    itself (a ``parentId`` of the same type): an id alone names a record of any type, and the first seed sharing it
    is usually of another type."""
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
            matched_res = (
                next(
                    (
                        r
                        for r in pool.all_resources()
                        if r.resource_id == sample_fk
                        and r.collection_path
                        and (
                            stems_related(stem, normalize_stem(r.collection_path))
                            or (r.collection_path.rstrip("/") or "/") == (col_path.rstrip("/") or "/")
                        )
                    ),
                    None,
                )
                if typed_fallback
                else pool.find(sample_fk)
            )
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



def pick_fk_testers(auth_actors: list[Any], parent: Resource, parent_tenant: str | None, *, deep: bool) -> list[Any]:
    """Up to 3 representative testers: distinct cross-tenant low-role actors + the lowest-privilege actor; with
    ``deep`` also a non-admin peer of the parent's own tenant when none was picked."""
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
    if deep and parent_tenant is not None and not any(
        a.tenant == parent_tenant and not is_admin_actor(a) for a in picked
    ):
        peer = next((a for a in candidates if a.tenant == parent_tenant and not is_admin_actor(a)), None)
        if peer is not None:
            picked.append(peer)
    return picked


def _fk_case(
    op_key: str, fk_field: str, parent: Resource, tester: str, anchor: Anchor, out: Any
) -> CaseResult | None:
    """Hand one FK injection measurement to the verdict rule."""
    return adjudicate_stage_probe(
        StageProbeEvidence(
            kind="FK_INJECTION",
            case_id=f"fk:{op_key}:{fk_field}:{parent.resource_id}:{tester}",
            operation=op_key,
            tester=tester,
            reproduced=bool(out.reproduced_effect),
            owner=parent.owner,
            resource_id=parent.resource_id,
            anchor=anchor,
            measurements={
                "action": "WRITE",
                "fk_field": fk_field,
                "foreign_parent_id": parent.resource_id,
                "primary_statuses": list(out.treatment_statuses),
                "evidence": list(out.evidence_tags),
            },
        )
    )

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
    deep: bool = False,
    typed_fallback: bool = False,
) -> None:
    """Stage 3 Pass 3: Refusal-anchored Cross-Scope Foreign-Key Injection on POST / PATCH / PUT.

    With ``deep`` (deep grounding): a non-admin peer of the parent's tenant is a tester too (a direct refusal of the
    parent anchors it like a cross-tenant one), and creates also inject references inside nested objects and lists
    of objects and file-path-like fields set to the path another owner's record stores."""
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
            or (deep and parent_tenant is not None and tester.tenant == parent_tenant and not is_admin_actor(tester))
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

    def _inject_deep(post_op: Any, col_norm: str) -> None:
        """Deep targets on create: nested references and file-path-like fields (one finding per create)."""
        jobs: list[tuple[FkTarget, Resource, Any, str]] = []
        for tgt in nested_fk_targets(post_op, fixtures._param_producers, known_stems):
            for parent in resolve_fk_parent_resources(
                col_path=col_norm, op_key=post_op.key, fk_field=tgt.path[-1], pool=pool, fixtures=fixtures,
                tenant_exclusive=tenant_exclusive, typed_fallback=typed_fallback,
            ):
                ref = pool.reference_id(parent.resource_id)
                if id_shaped(ref, tgt.leaf_schema):
                    leaf = typed_reference(ref, tgt.leaf_schema)
                    jobs.append((tgt, parent, leaf, str(leaf[0] if isinstance(leaf, list) else leaf)))
        for tgt, holder, path_value in file_path_targets(post_op, pool.all_resources()):
            jobs.append((tgt, holder, path_value, path_value))
        for tgt, parent, leaf, target in jobs:
            parent_tenant = tenant_exclusive.get(parent.resource_id) or parent.tenant
            for tester in pick_fk_testers(auth_actors, parent, parent_tenant, deep=True):
                deadline.check()
                if post_op.key in violated_ops:
                    return
                if not budget.can_afford(12):
                    return
                anchor = _verify_foreign_parent_anchor(parent, tester.name)
                if anchor is None or tester.name == parent.owner:
                    continue
                top = nested_override(post_op, tgt, leaf, seed=f"fk_{tester.name}")
                filled = fixtures._fill_foreign_keys(post_op, tester.name, {tgt.path[0]: top}, seed=f"fk_{tester.name}")
                top = set_leaf(filled.get(tgt.path[0], top) if isinstance(filled, dict) else top, tgt, leaf)
                out = runner.run_fk_create(
                    tester=tester.name, parent_owner=parent.owner, collection_path=post_op.path, fk_field=tgt.label,
                    foreign_value=top, repetitions=2, disposable=True, fk_path=tgt.path, target_value=target,
                )
                fk_case = _fk_case(post_op.key, tgt.label, parent, tester.name, anchor, out)
                if fk_case is not None:
                    violated_ops.add(post_op.key)
                    cases.append(fk_case)
                    return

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
        if not fk_fields and not deep:
            continue

        for fk_field, prop_schema in fk_fields:
            parents = resolve_fk_parent_resources(
                col_path=col_norm,
                op_key=post_op.key,
                fk_field=fk_field,
                pool=pool,
                fixtures=fixtures,
                tenant_exclusive=tenant_exclusive,
                typed_fallback=typed_fallback,
            )
            if not parents:
                continue

            for parent in parents:
                parent_tenant = tenant_exclusive.get(parent.resource_id) or parent.tenant
                picked = pick_fk_testers(auth_actors, parent, parent_tenant, deep=deep)

                # The foreign record is named by its id even when its route is addressed by a slug or name.
                parent_ref = pool.reference_id(parent.resource_id) if deep else pool.fk_value(parent.resource_id)
                if deep and not id_shaped(parent_ref, prop_schema):
                    continue  # never a slug in an integer or uuid reference
                if isinstance(prop_schema, dict) and prop_schema.get("type") == "array":
                    item_schema = prop_schema.get("items") if isinstance(prop_schema.get("items"), dict) else None
                    coerced_val: Any = [coerce_fk_value(parent_ref, item_schema)]
                else:
                    coerced_val = coerce_fk_value(parent_ref, prop_schema)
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
                            # a list reference is found in the created record element-wise
                            fk_path=(fk_field,) if deep and isinstance(coerced_val, list) else None,
                            target_value=str(coerced_val[0]) if deep and isinstance(coerced_val, list) else None,
                        )
                        fk_case = _fk_case(post_op.key, fk_field, parent, tester.name, parent_anchor, create_out)
                        if fk_case is not None:
                            violated_ops.add(post_op.key)
                            cases.append(fk_case)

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
                        fk_case = _fk_case(m_op.key, fk_field, parent, tester.name, parent_anchor, upd_out)
                        if fk_case is not None:
                            violated_ops.add(m_op.key)
                            cases.append(fk_case)
        if deep:
            _inject_deep(post_op, col_norm)
