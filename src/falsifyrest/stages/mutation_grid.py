"""Stage 3, pass 2: write, delete and state cases on fresh fixtures."""
from __future__ import annotations

from falsifyrest.config import RunConfig
from falsifyrest.engine.fixture_payloads import ProvisionedFixture
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grid.axes import (
    Action,
    DeclaredChannel,
    LifecycleGrantPair,
)
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.routes import find_association_pairs, find_item_operation, find_item_post_actions
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.stages.selection import resolve_assoc_child_ids, split_tester_rounds
from falsifyrest.substrate.budget import BudgetExhaustedError, Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    CaseResult,
    Resource,
    unwrap_object,
)
from falsifyrest.substrate.openapi import OpenAPISpec, match_trailing_slash
from falsifyrest.verdict.adjudicator import (
    adjudicate_grid_evidence,
)


def stage_mutation_grid(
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
    """Stage 3 Pass 2: Multi-field WRITE/PUT, DELETE, POST sub-actions, 2-param associations, and C4 Lifecycle.

    Coverage first: the ``breadth`` round runs one tester on one seed of every operation, one field per update, before
    any operation is measured a second time; rounds 0 and 1 then add the anonymous delete, the other fields, the
    remaining testers and the lifecycle cells. A request cap therefore costs depth, not whole operations.
    """
    tested_mutation_ops: set[tuple[str, str, str]] = set()
    has_anon = "anonymous" in client.actors

    def _mutation_cap_reached() -> bool:
        return mutation_request_cap is not None and budget.used >= mutation_request_cap

    for rnd in (("breadth", 0, 1) if config.grid.coverage_first else (0, 1)):
        seen_ops: set[str] = set()
        for resource in balanced_resources:
            if _mutation_cap_reached():
                return
            if not resource.collection_path:
                continue
            if rnd == "breadth":
                if resource.operation_path in seen_ops:
                    continue
                seen_ops.add(resource.operation_path)
            item_op = openapi.get("GET", resource.operation_path)
            req_auth = item_op.requires_auth if item_op else None
            other_actors = [a for a in client.actors.values() if not a.anonymous and a.name != resource.owner]
            first, rest = split_tester_rounds(client.actors.get(resource.owner), other_actors)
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

            if rnd == 0 and has_anon and config.grid.enable_write_delete and del_op is not None:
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

            for tester in first if rnd in ("breadth", 0) else rest:
                deadline.check()
                if _mutation_cap_reached():
                    return
                if rnd == "breadth" and tester is not first[0]:
                    break  # one tester per operation is enough for the breadth round
                if config.grid.enable_write_delete:
                    pair = f"{resource.owner}->{tester.name}"
                    if write_method and write_mutations:
                        # Fields the owner's own update was refused for are dropped before the next tester.
                        fresh_method, fresh_mutations = executor.pick_write_mutations(
                            resource, max_fields=config.grid.max_write_fields, methods=(write_method,)
                        )
                        if fresh_method == write_method and fresh_mutations:
                            write_mutations = fresh_mutations
                        for idx, changes in enumerate(write_mutations[:1] if rnd == "breadth" else write_mutations):
                            field_tag = next(iter(changes.keys()), f"f{idx}")
                            w_key = ("WRITE", resource.operation_path, pair, field_tag)
                            if w_key in tested_mutation_ops:
                                continue
                            if not budget.can_afford(15):
                                raise BudgetExhaustedError("Budget exhausted before WRITE case")
                            tested_mutation_ops.add(w_key)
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
                        # PUT is its own handler in many frameworks: measured next to PATCH whatever PATCH showed.
                        put_key = ("PUT", resource.operation_path, pair)
                        if write_method == "PATCH" and put_key not in tested_mutation_ops:
                            put_method, put_mutations = executor.pick_write_mutations(resource, max_fields=1, methods=("PUT",))
                            if put_method == "PUT" and put_mutations and budget.can_afford(15):
                                tested_mutation_ops.add(put_key)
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
                        # The child is the route's last parameter; the parent is this resource's own concrete item path.
                        p2_name = ref_op.path_params[-1]
                        child_ids = resolve_assoc_child_ids(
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
                            match_trailing_slash(f"{resource.item_path.rstrip('/')}/{rel_seg}/{cid}", assoc_tpl)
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
                    rnd != "breadth"
                    and config.grid.enable_lifecycle_revoke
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


def seed_private_owner_filter_fixtures(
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
