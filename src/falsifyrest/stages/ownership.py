"""Stage 2b: ownership-complete state synthesis (with state-complete and sharing-aware extensions).

After identity binding and seed harvesting the pool says who owns what. Authorization grids need every principal to
own an object at every level of the resource tree; a harvest only finds what the target happened to hold. This stage
creates the missing objects *as the principal that must own them*, parents first, through the ordinary fixture
machinery, and records them as seeds owned by that principal. It is opt-in (``GridConfig.ownership_budget_share``),
disposable targets only, bounded by a share of the request budget, and it never creates protected, auth-flow,
membership or principal (user/account) objects. Created objects are returned so the caller removes them at the end.

Two further dimensions share that budget (cumulative thresholds of the cap: ownership 60%, sharing 80%, state 100%;
unspent budget carries forward): ``state_synthesis`` creates, per owner, extra objects in reachable non-default
lifecycle states (``ownership_state``), and ``sharing`` creates objects an owner shared with a peer
(``ownership_sharing``). Both tag the seeds in the pool (``state`` / ``relation``) and report their cells.
"""
from __future__ import annotations

import json
import re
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
from falsifyrest.stages.ownership_plans import choose_peer, discover_share_routes, discover_state_transitions
from falsifyrest.stages.ownership_sharing import revoke_grant, run_sharing_synthesis
from falsifyrest.stages.ownership_state import run_state_synthesis
from falsifyrest.stages.selection import is_soft_capped
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Resource
from falsifyrest.substrate.openapi import OpenAPISpec, match_trailing_slash

# Parents created for one object at most (root, child, grandchild, great-grandchild).
MAX_CHAIN_DEPTH = 4
# Requests a creation needs at the least (create plus read-back); below this the stage stops.
_MIN_COST = 4
_TIME_SHARE = 0.3
# Body fields that say who may see an object. A created object takes the server's default for them.
_VISIBILITY_KEY_RE = re.compile(r"(?i)^(access_?control|visibility|privacy|is_?public|public|is_?private|private|is_?shared|shared)$")


def _visibility(body: Any) -> dict[str, str]:
    if not isinstance(body, dict):
        return {}
    return {k.lower(): json.dumps(v, sort_keys=True, default=str) for k, v in body.items() if _VISIBILITY_KEY_RE.match(k)}


def visibility_differs(made: Resource, harvested: list[Resource]) -> bool:
    """True when ``made`` (a synthesised object) shows visibility fields whose values no harvested object of its
    type shares. Such an object sits in a sharing state the target's own data does not show (``access_control:
    null``, i.e. public, where the lab's objects are group-restricted): another principal reading it says nothing
    about the type's policy, so it is not used as a seed. Nothing to compare with means no difference."""
    mine = _visibility(made.body)
    if not mine:
        return False
    sibs = [v for v in (_visibility(r.body) for r in harvested) if any(k in v for k in mine)]
    if not sibs:
        return False
    return all(any(sib[k] != val for k, val in mine.items() if k in sib) for sib in sibs)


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
    state: dict[str, Any] = field(default_factory=dict)
    sharing: dict[str, Any] = field(default_factory=dict)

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
            "state_synthesis": self.state,
            "sharing_synthesis": self.sharing,
        }


def _authenticated_actors(client: HTTPClient) -> list[str]:
    """Actors whose credentials the target accepted: some 2xx read in the ledger, no extra request needed."""
    ok = {o.probe.actor for o in client.ledger if o.is_2xx}
    return [a.name for a in client.actors.values() if not a.anonymous and a.name in ok]


class _Synthesizer:
    def __init__(
        self, *, client: HTTPClient, openapi: OpenAPISpec, pool: SeedPool, fixtures: FixtureManager,
        types: dict[str, ResourceType], report: OwnershipReport, deadline: Deadline, budget: RequestBudget, cap_used: int,
        priors: NamePriors,
    ) -> None:
        self.client, self.openapi, self.pool, self.fixtures = client, openapi, pool, fixtures
        self.types, self.report, self.deadline, self.budget = types, report, deadline, budget
        self.cap_used = cap_used  # absolute budget.used value at which the stage stops
        self.dead: set[tuple[str, str]] = set()
        self.created: list[ProvisionedFixture] = []
        self.actor_names: list[str] = []
        self.priors = priors

    def out_of_budget(self) -> bool:
        return (
            self.budget.used >= self.cap_used
            or not self.budget.can_afford(_MIN_COST)
            or is_soft_capped(self.deadline, fraction=_TIME_SHARE)
        )

    def _owned(self, actor: str, template: str) -> Resource | None:
        """The actor's default object of the type: a plain owned seed, not one synthesised for a state or a share."""
        return self.default_owned(actor, template)

    def default_owned(self, actor: str, template: str) -> Resource | None:
        return next(
            (r for r in self.pool.for_operation(template) if r.owner == actor and not self.pool.tags_for(r)), None
        )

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
                    collection = _under_parent(rt, parent)
            if "{" in collection:
                continue
            # The type's collection is rebuilt from path segments and loses the spec's trailing slash; a framework
            # that routes ``/things/`` only (Django) refuses or redirects the bare path, so align it with the create
            # route the spec declares for this very collection.
            collection = _align_with_create_route(collection, rt)
            fx = self.fixtures.create_fixture(
                owner=actor,
                collection_path=collection,
                parent_id=parent.resource_id if parent is not None else None,
                parent_path=parent.item_path if parent is not None else None,
            )
            if fx is None:
                continue
            made_keys = {(c.resource.operation_path, c.resource.resource_id) for c in self.created}
            harvested = [
                r for r in self.pool.for_operation(template)
                if not self.pool.tags_for(r) and (r.operation_path, r.resource_id) not in made_keys
            ]
            if visibility_differs(fx.resource, harvested):
                self.created.append(fx)  # removed with the others at the end, never a seed
                self.dead.add((actor, template))
                self.report.failed.append({"actor": actor, "type": template, "reason": "visibility_differs"})
                return None
            self.pool.add(fx.resource)
            self.created.append(fx)
            self.report.created.append({"actor": actor, "type": template, "path": fx.resource.item_path})
            return fx.resource
        self.dead.add((actor, template))
        self.report.failed.append({"actor": actor, "type": template})
        return None


def _under_parent(rt: ResourceType, parent: Resource) -> str:
    """``rt``'s collection under ``parent``'s concrete path when the two templates name their parameters differently:
    the collection template is the parent template plus literal segments, so those segments follow the parent."""
    parent_segs = [s for s in parent.item_path.strip("/").split("/") if s]
    tpl_segs = [s for s in (rt.parent or "").strip("/").split("/") if s]
    coll_segs = [s for s in rt.collection.strip("/").split("/") if s]
    if len(parent_segs) != len(tpl_segs) or any(s.startswith("{") for s in coll_segs[len(tpl_segs):]):
        return rt.collection
    return "/" + "/".join([*parent_segs, *coll_segs[len(tpl_segs):]])


def _align_with_create_route(collection: str, rt: ResourceType) -> str:
    """``collection`` with the trailing slash of ``rt``'s create route when that route posts to the collection."""
    create = [seg for seg in rt.create_path.strip("/").split("/") if seg]
    coll = [seg for seg in rt.collection.strip("/").split("/") if seg]
    same_route = len(create) == len(coll) and all(
        c == t or (c.startswith("{") and t.startswith("{")) for c, t in zip(create, coll, strict=True)
    )
    return match_trailing_slash(collection, rt.create_path) if same_route else collection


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
    state_synthesis: bool = False,
    max_states: int = 2,
    sharing: bool = False,
    identity: Any = None,
) -> tuple[OwnershipReport, list[ProvisionedFixture]]:
    """Fill the missing (principal, resource type) cells the budget share allows. Returns the report and the
    created fixtures (children last), which the caller must clean up. ``state_synthesis`` (at most ``max_states``
    non-default states per type) and ``sharing`` (needs ``identity``, the identity binder) spend the same share."""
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
        deadline=deadline, budget=budget, cap_used=start + report.budget_cap, priors=priors,
    )
    # Shallow types first, and every principal for one type before the next type: a cap then cuts the deep end of
    # the tree, never a whole principal.
    cells = sorted(
        ((a, t) for a in actors for t, rt in types.items() if rt.creatable and not before.owns(a, t)),
        key=lambda c: (types[c[1]].depth, c[1], actors.index(c[0])),
    )
    synth.actor_names = actors
    extras = state_synthesis or sharing
    synth.cap_used = start + int(report.budget_cap * (0.6 if extras else 1.0))
    for actor, template in cells:
        if synth.out_of_budget():
            break
        synth.ensure(actor, template)
    if sharing:
        synth.cap_used = start + int(report.budget_cap * (0.8 if state_synthesis else 1.0))
        _run_sharing(synth, protected, identity)
    if state_synthesis:
        synth.cap_used = start + report.budget_cap
        _run_states(synth, protected, max_states)
    after = compute_matrix(types, pool, actors)
    report.cells_filled_after = cell_counts(types, after)["filled"]
    report.matrix_after = after.to_dict()
    report.requests_spent = budget.used - start
    return report, synth.created


def _run_states(synth: _Synthesizer, protected: tuple[str, ...], max_states: int) -> None:
    plan = discover_state_transitions(synth.openapi, synth.priors, synth.types, protected, max_states)
    section = synth.report.state = {
        "enabled": True, "max_states_per_type": max_states,
        "planned": {t: [tr.state for tr in trs] for t, trs in plan.items()},
        "cells_creatable": len(synth.actor_names) * sum(len(v) for v in plan.values()),
    }
    run_state_synthesis(synth, synth.actor_names, plan, section)
    section["cells_filled"] = sum(1 for c in section.get("cells", []) if c["status"] == "filled")


def _run_sharing(synth: _Synthesizer, protected: tuple[str, ...], identity: Any) -> None:
    routes, skipped = discover_share_routes(synth.openapi, synth.priors, synth.types, protected)
    actors = synth.client.actors
    eligible = sum(
        1 for o in synth.actor_names for t in routes if choose_peer(actors[o], [actors[a] for a in synth.actor_names])
    )
    section = synth.report.sharing = {
        "enabled": True, "routes": {t: r.grant_path for t, r in routes.items()}, "skipped_routes": skipped,
        "cells_creatable": eligible, "revoked": 0, "not_revoked": 0,
    }
    if identity is None:
        section["skipped"] = "identity_unavailable"
        return
    run_sharing_synthesis(synth, routes, identity, section)
    section["cells_filled"] = sum(1 for c in section.get("cells", []) if c["status"] == "filled")


def cleanup_synthesized(fixtures: FixtureManager, created: list[ProvisionedFixture], report: OwnershipReport | None = None) -> None:
    """Delete the created objects, children before parents (reverse creation order)."""
    for fx in reversed(created):
        revoked = revoke_grant(fixtures, fx)  # a grant is taken back before the object it points at is deleted
        if report is not None and revoked is not None:
            report.sharing["revoked" if revoked else "not_revoked"] = report.sharing.get(
                "revoked" if revoked else "not_revoked", 0) + 1
        gone = fixtures.cleanup(fx)
        if report is not None:
            if gone:
                report.cleaned += 1
            else:
                report.not_cleaned += 1
