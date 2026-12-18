"""Stage 3, pass 1: READ, missing-authentication and cross-channel cases over the selected seeds."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import (
    Action,
    DeclaredChannel,
)
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.routes import find_item_sub_gets, match_normalized_prefix
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.selection import is_tester_own_identity_record, split_tester_rounds
from falsifyrest.stages.sub_get_parent import pick_nonempty_parent, sub_path
from falsifyrest.substrate.budget import BudgetExhaustedError, Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    CaseResult,
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import (
    adjudicate_grid_evidence,
)


def stage_read_grid(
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
    pool: SeedPool | None = None,
    breadth_first: bool = False,
    child_collections: bool = False,
) -> None:
    """Stage 3 Pass 1: READ, NoAuth, P2 Cross-Channel Discovery, and leaf item sub-GETs.

    Coverage first: the ``breadth`` round measures one tester on one seed of every operation (item routes and their
    leaf sub-reads) before any operation gets a second tester or seed. Round 0 then adds one tester per (rank, tenant
    relation) class and the anonymous actor on every selected seed; round 1 measures the remaining testers. A budget
    or time cut therefore costs depth, not whole operations. The breadth round is allowed a longer time share.
    """
    breadth_time_cap = (
        max(pass1_time_cap, deadline.timeout_seconds * 0.6)
        if pass1_time_cap is not None and deadline.timeout_seconds
        else pass1_time_cap
    )

    def _cap_reached(rnd: str | int) -> bool:
        if pass1_request_cap is not None and budget.used >= pass1_request_cap:
            return True
        time_cap = breadth_time_cap if rnd == "breadth" else pass1_time_cap
        return time_cap is not None and deadline.elapsed_seconds() >= time_cap

    has_anon = "anonymous" in client.actors
    sub_parents: dict[tuple[str, str], Resource] = {}
    done_items: set[tuple[str, str]] = set()
    done_subs: set[tuple[str, str, str]] = set()
    for rnd in (("breadth", 0, 1) if breadth_first else (0, 1)):
        seen_ops: set[str] = set()
        for resource in balanced_resources:
            deadline.check()
            if _cap_reached(rnd):
                break
            if rnd == "breadth":
                if resource.operation_path in seen_ops:
                    continue
                seen_ops.add(resource.operation_path)
            item_op = openapi.get("GET", resource.operation_path)
            req_auth = item_op.requires_auth if item_op else None

            if rnd == 0 and has_anon and (req_auth is True or resource.parent_path is not None) and budget.can_afford(3):
                for ev in resolver.resolve_case(
                    resource=resource,
                    tester_name="anonymous",
                    action=Action.READ,
                    spec_requires_auth=req_auth,
                    declared_channels=declared_channels,
                ):
                    cases.append(adjudicate_grid_evidence(ev))

            other_actors = [a for a in client.actors.values() if not a.anonymous and a.name != resource.owner]
            first, rest = split_tester_rounds(client.actors.get(resource.owner), other_actors)
            for tester in _round_testers(rnd, first, rest):
                deadline.check()
                if _cap_reached(rnd):
                    break
                if (resource.item_path, tester.name) in done_items:
                    continue
                if is_tester_own_identity_record(resource, resolver.executor.identity.verify(tester.name)):
                    continue
                if not budget.can_afford(3):
                    raise BudgetExhaustedError("Budget exhausted before next READ grid case")
                done_items.add((resource.item_path, tester.name))
                for ev in resolver.resolve_case(
                    resource=resource,
                    tester_name=tester.name,
                    action=Action.READ,
                    spec_requires_auth=req_auth,
                    declared_channels=declared_channels,
                ):
                    cases.append(adjudicate_grid_evidence(ev))
                if rnd == "breadth":
                    break  # one tester per operation is enough for the breadth round

            if _cap_reached(rnd):
                break

            for sub_op in find_item_sub_gets(
                openapi, resource.operation_path, priors=priors, include_collections=child_collections
            ):
                if _cap_reached(rnd):
                    break
                sub_tail = (match_normalized_prefix(sub_op.path.rstrip("/"), resource.operation_path) or "").strip("/")
                if not sub_tail:
                    continue
                parent = pick_nonempty_parent(
                    client=client,
                    pool=pool,
                    queries=queries,
                    resource=resource,
                    sub_key=sub_op.key,
                    sub_tail=sub_tail,
                    trailing_slash=sub_op.path.endswith("/"),
                    chosen=sub_parents,
                )
                sub_res = Resource(
                    resource_id=parent.resource_id,
                    owner=parent.owner,
                    operation_path=sub_op.path,
                    item_path=sub_path(parent, sub_tail, sub_op.path.endswith("/")),
                    collection_path=parent.collection_path,
                    parent_id=parent.resource_id,
                    parent_path=parent.item_path,
                    tenant=parent.tenant,
                    body=parent.body,
                )
                parent_q = queries.queries_for(f"GET {parent.operation_path}", parent.owner)
                if parent_q:
                    queries.record(sub_op.key, parent.owner, parent_q)
                sub_first, sub_rest = split_tester_rounds(
                    client.actors.get(parent.owner), [a for a in other_actors if a.name != parent.owner]
                )
                for tester in _round_testers(rnd, sub_first, sub_rest):
                    deadline.check()
                    if _cap_reached(rnd):
                        break
                    if (sub_op.key, sub_res.item_path, tester.name) in done_subs:
                        continue
                    if is_tester_own_identity_record(parent, resolver.executor.identity.verify(tester.name)):
                        continue
                    if not budget.can_afford(3):
                        raise BudgetExhaustedError("Budget exhausted before sub-GET READ case")
                    done_subs.add((sub_op.key, sub_res.item_path, tester.name))
                    tester_q = queries.queries_for(f"GET {parent.operation_path}", tester.name)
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
                    if rnd == "breadth":
                        break


def _round_testers(rnd: str | int, first: list[Any], rest: list[Any]) -> list[Any]:
    """Testers a round may measure; the breadth round stops after the first one that yields a case."""
    return first if rnd in ("breadth", 0) else rest
