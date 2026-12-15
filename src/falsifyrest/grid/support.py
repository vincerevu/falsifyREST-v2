"""Positive support for allowed intent hypotheses.

A hypothesis that no cell refuted is only *alive*. An allowed hypothesis is *supported* when a cell whose outcome it
predicts also shows the server drawing the line that hypothesis describes. The table is fixed and the same for every
application:

* TENANT_SHARED (reads only): the tester shares the owner's tenant and an actor outside it was refused. A tenant
  boundary says nothing about which members may change data, so it never supports a write or a delete.
* ROLE_ENTITLED: a lower role of the owner's tenant was refused the same action on the same item by an authorization
  refusal AND the tester's own collection listing presents the item, or the tester holds an administrative role over
  a non-admin owner. A not-found answer is no role line: the same item can be hidden from one actor by a scope
  (company, workspace) the configuration does not declare. A role line alone only shows that the tester's role may
  use the function; that the item lies inside the tester's scope must be shown on the item itself, and the server's
  own listing for the tester is that evidence (a team lead above the user line may still be limited to the team's
  records).
* PUBLIC (reads only): an anonymous read succeeded on a route the OpenAPI document explicitly leaves open.
* FIELD_PRIVATE: restricting the object's access field took the tester's (or a peer's) access away.
"""
from __future__ import annotations

from falsifyrest.grid.axes import Action, ActorSlot, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.grid.resolver_support import GridEvidence

_STATE_CELLS = (StateChange.ACCESS_FIELD_RESTRICT, StateChange.ACCESS_FIELD_OPEN)
_NOT_FOUND_STATUSES = frozenset({404, 410})


def refused_by_authorization(m: CellMeasurement) -> bool:
    # A not-found may be an undeclared scope and a 2xx (a silently ignored write) refuses nothing: only a
    # refusal status or a 4xx refusal message is a line drawn by role.
    return bool(m.statuses) and not any(s in _NOT_FOUND_STATUSES or 200 <= s < 300 for s in m.statuses)


def lower_role_refused(ev: GridEvidence) -> bool:
    """A lower role was refused this case's action on the item by an authorization refusal (a role line)."""
    return any(
        m.cell.actor_slot == ActorSlot.LOWER_ROLE
        and m.outcome == CellOutcome.WITHHELD
        and m.cell.channel == Channel.BY_ID.value
        and m.cell.action == ev.action
        and refused_by_authorization(m)
        for m in ev.measurements
    )


def tester_lists_item(ev: GridEvidence) -> bool:
    """The tester's own (unfiltered) collection listing presents the item."""
    return any(
        m.cell.actor_slot == ActorSlot.TESTER
        and m.cell.channel == Channel.LISTING.value
        and m.cell.state == StateChange.DEFAULT
        and m.outcome == CellOutcome.SHOWN
        for m in ev.measurements
    )


def _support_of(ev: GridEvidence, m: CellMeasurement) -> tuple[IntentHypothesis, str] | None:
    slot, cell = m.cell.actor_slot, m.cell
    if slot == ActorSlot.OUTSIDER and m.outcome == CellOutcome.WITHHELD and cell.state == StateChange.DEFAULT:
        if ev.action == Action.READ and ev.same_tenant:
            return IntentHypothesis.TENANT_SHARED, f"outsider {m.actor} refused on {cell.channel}"
    elif slot == ActorSlot.LOWER_ROLE and m.outcome == CellOutcome.WITHHELD:
        if (
            cell.channel == Channel.BY_ID.value
            and cell.action == ev.action
            and refused_by_authorization(m)
            and tester_lists_item(ev)
        ):
            return IntentHypothesis.ROLE_ENTITLED, (
                f"lower role {m.actor} refused {cell.action.value}; the tester's listing presents the item"
            )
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
