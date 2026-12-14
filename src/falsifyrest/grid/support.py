"""Positive support for allowed intent hypotheses, and the in-scope higher-role mutation probe.

A hypothesis that no cell refuted is only *alive*. An allowed hypothesis is *supported* when a cell whose outcome it
predicts also shows the server drawing the line that hypothesis describes. The table is fixed and the same for every
application:

* TENANT_SHARED (reads only): the tester shares the owner's tenant and an actor outside it was refused. A tenant
  boundary says nothing about which members may change data, so it never supports a write or a delete.
* ROLE_ENTITLED: a lower role of the owner's tenant was refused the same action on the same item, or the tester holds
  an administrative role over a non-admin owner.
* PUBLIC (reads only): an anonymous read succeeded on a route the OpenAPI document explicitly leaves open.
* FIELD_PRIVATE: restricting the object's access field took the tester's (or a peer's) access away.

The higher-role probe asks the question a tenant boundary cannot: an actor of higher role that can read the object
is refused the same mutation the tester performed. Every allowed explanation of the tester's mutation would extend
to that actor, so its refusal refutes them and anchors the verdict on the tester's own standing.
"""
from __future__ import annotations

from typing import Any

from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.primitives_support import CellMeasurement, role_rank
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.substrate.models import Actor, Resource

_STATE_CELLS = (StateChange.ACCESS_FIELD_RESTRICT, StateChange.ACCESS_FIELD_OPEN)
_HIGHER_ROLE_REFUTES = (IntentHypothesis.TENANT_SHARED, IntentHypothesis.ROLE_ENTITLED, IntentHypothesis.PUBLIC)


def _support_of(ev: GridEvidence, m: CellMeasurement) -> tuple[IntentHypothesis, str] | None:
    slot, cell = m.cell.actor_slot, m.cell
    if slot == ActorSlot.OUTSIDER and m.outcome == CellOutcome.WITHHELD and cell.state == StateChange.DEFAULT:
        if ev.action == Action.READ and ev.same_tenant:
            return IntentHypothesis.TENANT_SHARED, f"outsider {m.actor} refused on {cell.channel}"
    elif slot == ActorSlot.LOWER_ROLE and m.outcome == CellOutcome.WITHHELD:
        if cell.channel == Channel.BY_ID.value and cell.action == ev.action:
            return IntentHypothesis.ROLE_ENTITLED, f"lower role {m.actor} refused {cell.action.value}"
    elif slot == ActorSlot.ANONYMOUS and m.outcome == CellOutcome.SHOWN:
        if ev.action == Action.READ and ev.spec_requires_auth is False:
            return IntentHypothesis.PUBLIC, "anonymous read on a route the spec declares open"
    elif (
        cell.state in _STATE_CELLS
        and m.outcome == CellOutcome.FOLLOWS_STATE
        and slot in (ActorSlot.TESTER, ActorSlot.PEER)
    ):
        return IntentHypothesis.FIELD_PRIVATE, f"{m.actor} access follows the access field"
    return None


def supported_hypotheses(ev: GridEvidence, *, admin_entitled: bool = False) -> dict[IntentHypothesis, str]:
    """Allowed hypotheses that are alive and positively supported by a measured cell, with the reason."""
    if ev.primary_outcome != CellOutcome.SHOWN:
        return {}
    found: dict[IntentHypothesis, str] = {}
    for m in ev.measurements:
        hit = _support_of(ev, m)
        if hit is not None:
            found.setdefault(*hit)
    if admin_entitled:
        found.setdefault(IntentHypothesis.ROLE_ENTITLED, "administrative tester over a non-admin owner")
    return {h: why for h, why in found.items() if h in ev.alive_hypotheses}


def higher_role_candidates(owner: Actor, tester: Actor, actors: dict[str, Actor], *, limit: int = 2) -> list[str]:
    """Authenticated actors of strictly higher role than the tester, in the owner's tenant when one is declared."""
    rank = role_rank(tester.role)
    found = [
        a
        for a in actors.values()
        if not a.anonymous
        and a.name not in (owner.name, tester.name)
        and role_rank(a.role) > rank
        and (owner.tenant is None or a.tenant == owner.tenant)
    ]
    found.sort(key=lambda a: (role_rank(a.role), a.name))
    return [a.name for a in found[:limit]]


def probe_higher_role(
    executor: Any,
    *,
    resource: Resource,
    candidates: list[str],
    action: Action,
    write_changes: dict[str, Any] | None,
    write_method: str | None,
) -> tuple[list[CellMeasurement], CellMeasurement | None]:
    """Measure the tester's mutation as each higher role that can read the object; stop at the first refusal."""
    measured: list[CellMeasurement] = []
    cell = Cell(actor_slot=ActorSlot.HIGHER_ROLE, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=action)
    for name in candidates:
        if not executor.client.budget.can_afford(16):
            break
        scope = executor.runner.run_read(resource=resource, tester=name, repetitions=2, tag="cell:HIGHER_ROLE_SCOPE")
        if not scope.reproduced_effect:
            measured.append(CellMeasurement(cell, name, CellOutcome.UNAVAILABLE, detail="HIGHER_ROLE_CANNOT_READ"))
            continue
        m = executor.execute(
            cell,
            resource=resource,
            actor_name=name,
            write_changes=write_changes if action == Action.WRITE else None,
            write_method=write_method if action == Action.WRITE else None,
        )
        measured.append(m)
        if m.outcome == CellOutcome.WITHHELD and m.anchor is not None:
            return measured, m
    return measured, None


def apply_higher_role_refusal(ev: GridEvidence, m: CellMeasurement) -> None:
    """Record an in-scope higher-role refusal: it anchors the case and refutes the allowed explanations."""
    ev.measurements.append(m)
    if m.anchor is not None:
        ev.anchors.append(m.anchor)
    for hyp in _HIGHER_ROLE_REFUTES:
        if hyp in ev.alive_hypotheses:
            ev.alive_hypotheses.discard(hyp)
            ev.refuted_hypotheses.add(hyp)
    ev.relevant_actors = (ev.relevant_actors or frozenset()) | {m.actor}
