"""Stage 3, breadth: a case for every parameter-free read and create operation the seeded grid never reaches.

The seeded grid measures item routes. Collection reads (``GET /things``) and creates (``POST /things``) have no
seed to hang a cell on, so without this stage they only ever got a case when an anonymous call succeeded. Here each
one is measured once as the anonymous actor through the ordinary grid path and judged by the ordinary adjudicator:
a repeated refusal is SUPPORTED, a success is judged on the spec's authentication requirement, anything else is
UNRESOLVED. Nothing here decides a verdict.
"""
from __future__ import annotations

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, DeclaredChannel, StateChange
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.routes import extract_resource_id
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.priors.vocabulary import AUTH_FLOW_PATH_RE
from falsifyrest.stages.selection import _scatter_key, is_soft_capped
from falsifyrest.stages.zero_param import _record_ids, zero_param_get_targets
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    Observation,
    Resource,
    ScopeEvidenceSource,
    is_soft_error_obs,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import adjudicate_grid_evidence

# Share of the time budget after which this stage stops starting new operations.
_TIME_SHARE = 0.4
# A read needs the owner control plus two tester reads; a create two attempts plus cleanup.
_READ_COST = 3
_CREATE_COST = 4


def _owner_view(client: HTTPClient, concrete_path: str) -> tuple[str, str, dict] | None:
    """The first authenticated 2xx read of ``concrete_path`` already in the ledger: ``(actor, record id, body)``."""
    for obs in client.ledger:
        p = obs.probe
        actor = client.actors.get(p.actor)
        if p.method != "GET" or p.path.split("?", 1)[0] != concrete_path or actor is None or actor.anonymous:
            continue
        if not obs.is_2xx or not obs.is_json:
            continue
        ids = sorted(_record_ids(obs.body_json))
        body = obs.body_json if isinstance(obs.body_json, dict) else {}
        return p.actor, (ids[0] if ids else ""), body
    return None


def stage_listing_read_cases(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    identity: IdentityBinder,
    priors: NamePriors,
    pool: SeedPool | None,
    resolver: GridResolver,
    declared_channels: list[DeclaredChannel],
    cases: list[CaseResult],
) -> None:
    """One anonymous READ case for each seedless GET (collection, enum-suffixed) that has no case yet."""
    if "anonymous" not in client.actors:
        return
    targets, _ = zero_param_get_targets(openapi, identity, priors, pool)
    covered = {c.operation for c in cases}
    for op, concrete_path in sorted(targets, key=lambda t: _scatter_key(t[1])):
        if op.key in covered:
            continue
        if is_soft_capped(deadline, fraction=_TIME_SHARE) or not budget.can_afford(_READ_COST):
            return
        deadline.check()
        view = _owner_view(client, concrete_path)
        if view is None:
            continue
        owner, rid, body = view
        owner_actor = client.actors[owner]
        resource = Resource(
            resource_id=rid,
            owner=owner,
            operation_path=op.path,
            item_path=concrete_path,
            tenant=owner_actor.tenant,
            body=body,
        )
        for ev in resolver.resolve_case(
            resource=resource,
            tester_name="anonymous",
            action=Action.READ,
            spec_requires_auth=op.requires_auth,
            declared_channels=declared_channels,
        ):
            cases.append(adjudicate_grid_evidence(ev))
        covered.add(op.key)


def _create_measurement(attempts: list[Observation | None], op_key: str) -> CellMeasurement:
    cell = Cell(actor_slot=ActorSlot.ANONYMOUS, channel=Channel.BY_ID.value, state=StateChange.DEFAULT,
                action=Action.WRITE)
    seen = [o for o in attempts if o is not None]
    statuses = tuple(o.status_code for o in seen if o.status_code is not None)
    if len(seen) >= 2 and all(
        o.is_2xx and not is_soft_error_obs(o) and isinstance(o.body_json, dict) and extract_resource_id(o.body_json)
        for o in seen
    ):
        # A record came back each time: the anonymous caller created something, not merely got a 2xx.
        return CellMeasurement(cell, "anonymous", CellOutcome.SHOWN, statuses=statuses, detail="CREATE_REPRODUCED")
    if len(seen) >= 2 and all(o.is_refusal for o in seen):
        anchor = Anchor(
            kind="SERVER_REFUSAL",
            source=ScopeEvidenceSource.SERVER_REFUSAL,
            operation=op_key,
            actor="anonymous",
            statuses=statuses,
            detail="Anonymous create refused repeatedly",
        )
        return CellMeasurement(cell, "anonymous", CellOutcome.WITHHELD, anchor=anchor, statuses=statuses,
                               detail="CREATE_DENIED")
    return CellMeasurement(cell, "anonymous", CellOutcome.UNAVAILABLE, statuses=statuses,
                           detail="CREATE_NOT_CONCLUSIVE")


def stage_anonymous_create_cases(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    priors: NamePriors,
    fixtures: FixtureManager,
    protected: list[str],
    cases: list[CaseResult],
) -> None:
    """One anonymous create case for each parameter-free POST without a case. Disposable targets only."""
    covered = {c.operation for c in cases}
    auth_names = [a.name for a in client.actors.values() if not a.anonymous]
    posts = [
        op
        for op in openapi.operations_by_method("POST")
        if not op.path_params
        and op.key not in covered
        and not priors.is_self_identity_path(op.path)
        and not AUTH_FLOW_PATH_RE.search(op.path)
        and not is_protected_operation("POST", op.path, explicit_protected=protected)
    ]
    for op in sorted(posts, key=lambda o: _scatter_key(o.path)):
        if is_soft_capped(deadline, fraction=_TIME_SHARE) or not budget.can_afford(_CREATE_COST):
            return
        deadline.check()
        attempts = [
            fixtures.probe_zero_param_post(actor="anonymous", post_op=op, cleanup_actors=auth_names)
            for _ in range(2)
        ]
        m = _create_measurement(attempts, op.key)
        ev = GridEvidence(
            case_id=f"grid:{op.key}::anonymous",
            operation=op.key,
            resource=Resource(resource_id="", owner="", operation_path=op.path, item_path=op.path),
            tester="anonymous",
            action=Action.WRITE,
            primary_outcome=m.outcome,
            primary_statuses=m.statuses,
            spec_requires_auth=op.requires_auth,
            tester_anonymous=True,
            measurements=[m],
            evidence_tags=list(m.evidence_tags),
            detail=m.detail,
        )
        if m.anchor is not None:
            ev.anchors.append(m.anchor)
        cases.append(adjudicate_grid_evidence(ev))
