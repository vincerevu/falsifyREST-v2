"""Stage 3, pass 1: READ, missing-authentication and cross-channel cases over the selected seeds."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import (
    Action,
    DeclaredChannel,
)
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grounding.routes import find_item_operation, find_item_sub_gets, match_normalized_prefix
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.hypothesis_scheduler import HypothesisTracker, pick_directed
from falsifyrest.stages.selection import is_tester_own_identity_record, split_tester_rounds
from falsifyrest.stages.sub_get_parent import owner_control_nonempty, pick_nonempty_parent, sub_path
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
    hypothesis_scheduling: bool = False,
    evidence_sink: dict[int, GridEvidence] | None = None,
) -> None:
    """Stage 3 Pass 1: READ, NoAuth, P2 Cross-Channel Discovery, and leaf item sub-GETs.

    Coverage first: the ``breadth`` round measures one tester on one seed of every operation (item routes and their
    leaf sub-reads) before any operation gets a second tester or seed. Round 0 then adds one tester per (rank, tenant
    relation) class and the anonymous actor on every selected seed; round 1 measures the remaining testers. A budget
    or time cut therefore costs depth, not whole operations. The breadth round is allowed a longer time share.

    ``hypothesis_scheduling`` keeps the breadth round and replaces rounds 0 and 1 by hypothesis-directed depth
    (``_directed_depth``): every remaining (object, tester) pair is still measured if the budget allows, but the pairs
    that split the alive intents of an object go first. ``evidence_sink`` receives each case's evidence by its index
    in ``cases`` (for later anchor seeking).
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
    def _append(ev: GridEvidence) -> None:
        cases.append(adjudicate_grid_evidence(ev))
        if evidence_sink is not None:
            evidence_sink[len(cases) - 1] = ev

    rounds: tuple[str | int, ...] = ("breadth", 0, 1) if breadth_first else (0, 1)
    if hypothesis_scheduling:
        rounds = ("breadth",) if breadth_first else ()
    for rnd in rounds:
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
                    _append(ev)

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
                    _append(ev)
                if rnd == "breadth":
                    break  # one tester per operation is enough for the breadth round

            if _cap_reached(rnd):
                break

            for sub_op in find_item_sub_gets(
                openapi, resource.operation_path, priors=priors, include_collections=child_collections
            ):
                if _cap_reached(rnd):
                    break
                built = _sub_target(
                    sub_op, resource, client=client, pool=pool, queries=queries, sub_parents=sub_parents
                )
                if built is None:
                    continue
                parent, sub_res = built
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
                        _append(ev)
                    if rnd == "breadth":
                        break

    if hypothesis_scheduling:
        directed = _DirectedReadDepth(
            deps={
                "client": client, "openapi": openapi, "budget": budget, "deadline": deadline, "queries": queries,
                "priors": priors, "resolver": resolver, "declared_channels": declared_channels, "cases": cases,
                "pool": pool, "child_collections": child_collections,
            },
            cap_reached=lambda: _cap_reached(0),
            append=_append,
            done_items=done_items,
            done_subs=done_subs,
            sub_parents=sub_parents,
        )
        directed.build_targets(balanced_resources)
        directed.run_all()

def _sub_target(
    sub_op: Any,
    resource: Resource,
    *,
    client: HTTPClient,
    pool: SeedPool | None,
    queries: QueryCarrier,
    sub_parents: dict[tuple[str, str], Resource],
) -> tuple[Resource, Resource] | None:
    """The parent a sub-GET is measured on and the sub-resource itself; records the parent's query for the owner."""
    sub_tail = (match_normalized_prefix(sub_op.path.rstrip("/"), resource.operation_path) or "").strip("/")
    if not sub_tail:
        return None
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
    if _coverage_only_sub_get(client, sub_op, sub_tail) and not owner_control_nonempty(
        sub_parents, sub_op.key, resource.owner
    ):
        # A sub-read only the coverage extensions reach (a multi-segment tail, a child collection) whose owner
        # control is empty (null, {}, []) on every parent tried shows nothing of the object: a tester's identical
        # empty 2xx would be read as access. It is not measured.
        return None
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
    return parent, sub_res


def _coverage_only_sub_get(client: HTTPClient, sub_op: Any, sub_tail: str) -> bool:
    """Sub-reads the baseline did not measure: several literal segments, or a child collection with an item route."""
    if "/" in sub_tail:
        return True
    spec = getattr(client, "openapi", None)
    return spec is not None and find_item_operation(spec, sub_op.path) is not None


@dataclass
class _ReadTarget:
    """One object of the read pass: an item seed, or a sub-GET measured on a parent seed."""

    resource: Resource
    spec_requires_auth: bool | None
    testers: list[Any]  # baseline order: first round, then the rest
    first_count: int
    anonymous_ok: bool = False
    sub_op: Any = None
    parent: Resource | None = None


class _DirectedReadDepth:
    """Depth after the breadth floor, directed by the intents still alive per object.

    Each sweep visits every object once and measures its best candidate tester (anonymous included where round 0
    would measure it) if that candidate splits at least one pair of alive intents. Sweeps repeat until no candidate
    splits anything; the pairs left are then measured in the baseline order (round 0 testers, then the rest), so a
    budget cut drops the least informative pairs first.
    """

    def __init__(self, *, deps: dict[str, Any], cap_reached: Callable[[], bool],
                 append: Callable[[GridEvidence], None], done_items: set[tuple[str, str]],
                 done_subs: set[tuple[str, str, str]], sub_parents: dict[tuple[str, str], Resource]) -> None:
        self.d = deps
        self.client: HTTPClient = deps["client"]
        self.cases: list[CaseResult] = deps["cases"]
        self.cap_reached = cap_reached
        self.append = append
        self.done_items = done_items
        self.done_subs = done_subs
        self.sub_parents = sub_parents
        self.done_anon: set[str] = set()
        self.tracker = HypothesisTracker(self.client.actors)
        self.tracker.observe(self.cases)
        self.targets: list[_ReadTarget] = []

    def build_targets(self, balanced_resources: list[Resource]) -> None:
        openapi: OpenAPISpec = self.d["openapi"]
        has_anon = "anonymous" in self.client.actors
        for resource in balanced_resources:
            self.d["deadline"].check()
            if self.cap_reached():
                break
            item_op = openapi.get("GET", resource.operation_path)
            req_auth = item_op.requires_auth if item_op else None
            others = [a for a in self.client.actors.values() if not a.anonymous and a.name != resource.owner]
            first, rest = split_tester_rounds(self.client.actors.get(resource.owner), others)
            self.targets.append(_ReadTarget(
                resource=resource, spec_requires_auth=req_auth, testers=first + rest, first_count=len(first),
                anonymous_ok=has_anon and (req_auth is True or resource.parent_path is not None),
            ))
            for sub_op in find_item_sub_gets(
                openapi, resource.operation_path, priors=self.d["priors"], include_collections=self.d["child_collections"]
            ):
                built = _sub_target(sub_op, resource, client=self.client, pool=self.d["pool"],
                                    queries=self.d["queries"], sub_parents=self.sub_parents)
                if built is None:
                    continue
                parent, sub_res = built
                sub_first, sub_rest = split_tester_rounds(
                    self.client.actors.get(parent.owner), [a for a in others if a.name != parent.owner]
                )
                self.targets.append(_ReadTarget(
                    resource=sub_res, spec_requires_auth=sub_op.requires_auth, testers=sub_first + sub_rest,
                    first_count=len(sub_first), sub_op=sub_op, parent=parent,
                ))

    def eligible(self, tgt: _ReadTarget, testers: list[Any], *, with_anonymous: bool) -> list[str]:
        identity = self.d["resolver"].executor.identity
        res = tgt.resource
        names: list[str] = []
        if with_anonymous and tgt.anonymous_ok and res.item_path not in self.done_anon:
            names.append("anonymous")
        for tester in testers:
            if tgt.sub_op is None:
                if (res.item_path, tester.name) in self.done_items or is_tester_own_identity_record(
                    res, identity.verify(tester.name)
                ):
                    continue
            elif (tgt.sub_op.key, res.item_path, tester.name) in self.done_subs or is_tester_own_identity_record(
                tgt.parent, identity.verify(tester.name)
            ):
                continue
            names.append(tester.name)
        return names

    def run(self, tgt: _ReadTarget, name: str) -> None:
        budget: RequestBudget = self.d["budget"]
        queries: QueryCarrier = self.d["queries"]
        res = tgt.resource
        if name == "anonymous":
            self.done_anon.add(res.item_path)
            if not budget.can_afford(3):
                return
        elif tgt.sub_op is None:
            if not budget.can_afford(3):
                raise BudgetExhaustedError("Budget exhausted before next READ grid case")
            self.done_items.add((res.item_path, name))
        else:
            if not budget.can_afford(3):
                raise BudgetExhaustedError("Budget exhausted before sub-GET READ case")
            self.done_subs.add((tgt.sub_op.key, res.item_path, name))
            tester_q = queries.queries_for(f"GET {tgt.parent.operation_path}", name) if tgt.parent else None
            if tester_q:
                queries.record(tgt.sub_op.key, name, tester_q)
        start = len(self.cases)
        for ev in self.d["resolver"].resolve_case(
            resource=res, tester_name=name, action=Action.READ, spec_requires_auth=tgt.spec_requires_auth,
            declared_channels=self.d["declared_channels"],
        ):
            self.append(ev)
        self.tracker.observe(self.cases[start:])

    def _sweep(self) -> bool | None:
        """One directed sweep: True if a case ran, False if none split anything, None when a cap stops the pass."""
        progressed = False
        for tgt in self.targets:
            self.d["deadline"].check()
            if self.cap_reached():
                return None
            res = tgt.resource
            scored = [
                (name, self.tracker.score(
                    operation=f"GET {res.operation_path}", resource_id=res.resource_id, owner=res.owner,
                    action=Action.READ, actor_name=name, spec_requires_auth=tgt.spec_requires_auth,
                ))
                for name in self.eligible(tgt, tgt.testers, with_anonymous=True)
            ]
            pick = pick_directed(scored)
            if pick is not None:
                self.run(tgt, pick)
                progressed = True
        return progressed

    def run_all(self) -> None:
        while True:
            swept = self._sweep()
            if swept is None:
                return
            if not swept:
                break
        # Pairs no alive intent split: measured last, in the baseline order (round 0 testers, then the rest).
        for in_first in (True, False):
            for tgt in self.targets:
                testers = tgt.testers[: tgt.first_count] if in_first else tgt.testers[tgt.first_count :]
                for name in self.eligible(tgt, testers, with_anonymous=in_first):
                    self.d["deadline"].check()
                    if self.cap_reached():
                        return
                    self.run(tgt, name)


def _round_testers(rnd: str | int, first: list[Any], rest: list[Any]) -> list[Any]:
    """Testers a round may measure; the breadth round stops after the first one that yields a case."""
    return first if rnd in ("breadth", 0) else rest
