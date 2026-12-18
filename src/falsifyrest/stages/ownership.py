"""Stage 2b: ownership-complete state synthesis.

After identity binding and seed harvesting the pool says who owns what. Authorization grids need every principal to
own an object at every level of the resource tree; a harvest only finds what the target happened to hold. This stage
creates the missing objects *as the principal that must own them*, parents first, through the ordinary fixture
machinery, and records them as seeds owned by that principal. It is opt-in (``GridConfig.ownership_budget_share``),
disposable targets only, bounded by a share of the request budget, and it never creates protected, auth-flow,
membership or principal (user/account) objects. Created objects are returned so the caller removes them at the end.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.engine.fixture_payloads import ProvisionedFixture
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grounding.routes import fill_path
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.ownership_matrix import (
    ResourceType,
    build_producer_graph,
    cell_counts,
    compute_matrix,
)
from falsifyrest.stages.selection import is_soft_capped
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Resource
from falsifyrest.substrate.openapi import OpenAPISpec

# Parents created for one object at most (root, child, grandchild, great-grandchild).
MAX_CHAIN_DEPTH = 4
# Requests a creation needs at the least (create plus read-back); below this the stage stops.
_MIN_COST = 4
_TIME_SHARE = 0.3


@dataclass
class OwnershipReport:
    """What the stage saw and did; serialised into the run manifest."""

    enabled: bool = False
    skipped: str = ""
    budget_cap: int = 0
    requests_spent: int = 0
    cells_creatable: int = 0
    cells_filled_before: int = 0
    cells_filled_after: int = 0
    created: list[dict[str, str]] = field(default_factory=list)
    failed: list[dict[str, str]] = field(default_factory=list)
    skipped_types: dict[str, str] = field(default_factory=dict)
    matrix_before: dict[str, Any] = field(default_factory=dict)
    matrix_after: dict[str, Any] = field(default_factory=dict)
    cleaned: int = 0
    not_cleaned: int = 0

    def to_dict(self) -> dict[str, Any]:
        def ratio(n: int) -> float:
            return round(n / self.cells_creatable, 4) if self.cells_creatable else 0.0

        return {
            "enabled": self.enabled,
            "skipped": self.skipped,
            "budget_cap": self.budget_cap,
            "requests_spent": self.requests_spent,
            "cells_creatable": self.cells_creatable,
            "cells_filled_before": self.cells_filled_before,
            "cells_filled_after": self.cells_filled_after,
            "fill_ratio_before": ratio(self.cells_filled_before),
            "fill_ratio_after": ratio(self.cells_filled_after),
            "created": self.created,
            "failed": self.failed,
            "skipped_types": self.skipped_types,
            "cleaned": self.cleaned,
            "not_cleaned": self.not_cleaned,
            "matrix_before": self.matrix_before,
            "matrix_after": self.matrix_after,
        }


def _authenticated_actors(client: HTTPClient) -> list[str]:
    """Actors whose credentials the target accepted: some 2xx read in the ledger, no extra request needed."""
    ok = {o.probe.actor for o in client.ledger if o.is_2xx}
    return [a.name for a in client.actors.values() if not a.anonymous and a.name in ok]


class _Synthesizer:
    def __init__(
        self, *, client: HTTPClient, openapi: OpenAPISpec, pool: SeedPool, fixtures: FixtureManager,
        types: dict[str, ResourceType], report: OwnershipReport, deadline: Deadline, budget: RequestBudget, cap_used: int,
    ) -> None:
        self.client, self.openapi, self.pool, self.fixtures = client, openapi, pool, fixtures
        self.types, self.report, self.deadline, self.budget = types, report, deadline, budget
        self.cap_used = cap_used  # absolute budget.used value at which the stage stops
        self.dead: set[tuple[str, str]] = set()
        self.created: list[ProvisionedFixture] = []

    def out_of_budget(self) -> bool:
        return (
            self.budget.used >= self.cap_used
            or not self.budget.can_afford(_MIN_COST)
            or is_soft_capped(self.deadline, fraction=_TIME_SHARE)
        )

    def _owned(self, actor: str, template: str) -> Resource | None:
        return next((r for r in self.pool.for_operation(template) if r.owner == actor), None)

    def _visible(self, actor: str, template: str) -> list[Resource]:
        """Objects of ``template`` that ``actor`` lists without owning (a shared parent it may create under)."""
        out = []
        for r in self.pool.for_operation(template):
            if r.owner != actor and r.collection_path and r.resource_id in self.pool.ids_for_path(r.collection_path, actor=actor):
                out.append(r)
        return out

    def ensure(self, actor: str, template: str, depth: int = 0) -> Resource | None:
        """An object of ``template`` owned by ``actor``: an existing seed, else a new one (parents first)."""
        have = self._owned(actor, template)
        if have is not None:
            return have
        rt = self.types[template]
        if (actor, template) in self.dead or depth >= MAX_CHAIN_DEPTH or self.out_of_budget():
            return None
        parents: list[Resource | None] = [None]
        if rt.parent is not None:
            own_parent = self.ensure(actor, rt.parent, depth + 1)
            parents = [own_parent] if own_parent is not None else []
            parents += self._visible(actor, rt.parent)[:1]
            if not parents:
                self.dead.add((actor, template))
                return None
        for parent in parents:
            if self.out_of_budget():
                return None
            collection = rt.collection
            if parent is not None and rt.parent is not None:
                params = self.openapi.extract_path_params(rt.parent, parent.item_path)
                collection = fill_path(rt.collection, params)
            if "{" in collection:
                continue
            fx = self.fixtures.create_fixture(
                owner=actor,
                collection_path=collection,
                parent_id=parent.resource_id if parent is not None else None,
                parent_path=parent.item_path if parent is not None else None,
            )
            if fx is None:
                continue
            self.pool.add(fx.resource)
            self.created.append(fx)
            self.report.created.append({"actor": actor, "type": template, "path": fx.resource.item_path})
            return fx.resource
        self.dead.add((actor, template))
        self.report.failed.append({"actor": actor, "type": template})
        return None


def synthesize_ownership(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    fixtures: FixtureManager,
    priors: NamePriors,
    budget: RequestBudget,
    deadline: Deadline,
    protected: tuple[str, ...] = (),
    budget_share: float = 0.0,
    disposable: bool = False,
) -> tuple[OwnershipReport, list[ProvisionedFixture]]:
    """Fill the missing (principal, resource type) cells the budget share allows. Returns the report and the
    created fixtures (children last), which the caller must clean up."""
    report = OwnershipReport()
    if budget_share <= 0:
        report.skipped = "disabled"
        return report, []
    if not disposable:
        report.skipped = "target_not_disposable"
        return report, []
    report.enabled = True
    types = build_producer_graph(openapi, priors, protected)
    report.skipped_types = {t: rt.skip_reason for t, rt in types.items() if not rt.creatable}
    actors = _authenticated_actors(client)
    before = compute_matrix(types, pool, actors)
    counts = cell_counts(types, before)
    report.cells_creatable, report.cells_filled_before = counts["creatable"], counts["filled"]
    report.matrix_before = before.to_dict()
    start = budget.used
    report.budget_cap = int(budget.limit * budget_share)
    synth = _Synthesizer(
        client=client, openapi=openapi, pool=pool, fixtures=fixtures, types=types, report=report,
        deadline=deadline, budget=budget, cap_used=start + report.budget_cap,
    )
    # Shallow types first, and every principal for one type before the next type: a cap then cuts the deep end of
    # the tree, never a whole principal.
    cells = sorted(
        ((a, t) for a in actors for t, rt in types.items() if rt.creatable and not before.owns(a, t)),
        key=lambda c: (types[c[1]].depth, c[1], actors.index(c[0])),
    )
    for actor, template in cells:
        if synth.out_of_budget():
            break
        synth.ensure(actor, template)
    after = compute_matrix(types, pool, actors)
    report.cells_filled_after = cell_counts(types, after)["filled"]
    report.matrix_after = after.to_dict()
    report.requests_spent = budget.used - start
    return report, synth.created


def cleanup_synthesized(fixtures: FixtureManager, created: list[ProvisionedFixture], report: OwnershipReport | None = None) -> None:
    """Delete the created objects, children before parents (reverse creation order)."""
    for fx in reversed(created):
        gone = fixtures.cleanup(fx)
        if report is not None:
            if gone:
                report.cleaned += 1
            else:
                report.not_cleaned += 1
