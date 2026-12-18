"""Stage 3, pass 1: READ, missing-authentication and cross-channel cases over the selected seeds."""
from __future__ import annotations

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
) -> None:
    """Stage 3 Pass 1: READ, NoAuth, P2 Cross-Channel Discovery, and leaf item sub-GETs."""

    def _pass1_cap_reached() -> bool:
        if pass1_request_cap is not None and budget.used >= pass1_request_cap:
            return True
        return pass1_time_cap is not None and deadline.elapsed_seconds() >= pass1_time_cap

    has_anon = "anonymous" in client.actors
    sub_parents: dict[tuple[str, str], Resource] = {}
    sub_done: set[tuple[int, str, str]] = set()
    # Round 0 measures one tester per (rank, tenant relation) class on every resource; round 1 measures the rest.
    for rnd in (0, 1):
        for resource in balanced_resources:
            deadline.check()
            if _pass1_cap_reached():
                return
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
            for tester in first if rnd == 0 else rest:
                deadline.check()
                if _pass1_cap_reached():
                    return
                if is_tester_own_identity_record(resource, resolver.executor.identity.verify(tester.name)):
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
                return

            for sub_op in find_item_sub_gets(openapi, resource.operation_path, priors=priors):
                if _pass1_cap_reached():
                    return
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
                if (rnd, sub_op.key, parent.item_path) in sub_done:
                    continue
                sub_done.add((rnd, sub_op.key, parent.item_path))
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
                for tester in sub_first if rnd == 0 else sub_rest:
                    deadline.check()
                    if _pass1_cap_reached():
                        return
                    if is_tester_own_identity_record(parent, resolver.executor.identity.verify(tester.name)):
                        continue
                    if not budget.can_afford(3):
                        raise BudgetExhaustedError("Budget exhausted before sub-GET READ case")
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
