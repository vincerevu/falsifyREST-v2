"""Information-gain / cost-aware cell selector and cross-channel discovery strategy."""
from __future__ import annotations

from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    Channel,
    DeclaredChannel,
    StateChange,
)
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.predictions import UNKNOWN, predict
from falsifyrest.substrate.models import Resource


def build_candidate_cells(
    *,
    resource: Resource,
    available_slots: set[ActorSlot],
    action: Action = Action.READ,
    declared_channels: list[DeclaredChannel] | None = None,
    enable_state_axis: bool = True,
    exclude_by_id_tester: bool = True,
) -> list[Cell]:
    """Generate the applicable grid cells for ``resource`` given available actors & channels."""
    channels: list[str] = [Channel.BY_ID.value]
    if resource.collection_path:
        channels.append(Channel.LISTING.value)
        channels.append(Channel.OWNER_FILTER.value)
    if resource.parent_path:
        channels.append(Channel.PARENT_EMBED.value)
        channels.append(Channel.INCLUDE.value)
    for decl in declared_channels or []:
        channels.append(decl.name)

    cells: list[Cell] = []
    for ch in channels:
        for slot in (
            ActorSlot.TESTER,
            ActorSlot.ANONYMOUS,
            ActorSlot.OUTSIDER,
            ActorSlot.LOWER_ROLE,
            ActorSlot.PEER,
        ):
            if slot not in available_slots:
                continue
            if exclude_by_id_tester and ch == Channel.BY_ID.value and slot == ActorSlot.TESTER:
                continue
            # Whether another actor may change or remove the record is measured by that same action on it,
            # never by what that actor can read.
            if action != Action.READ and slot != ActorSlot.TESTER and ch != Channel.BY_ID.value:
                continue
            # Non-BY_ID channels apply to READ observations (cross-channel read leaks & listing contrasts).
            cell_action = action if ch == Channel.BY_ID.value else Action.READ
            cells.append(Cell(actor_slot=slot, channel=ch, state=StateChange.DEFAULT, action=cell_action))

    if enable_state_axis and resource.collection_path:
        for slot in (ActorSlot.TESTER, ActorSlot.PEER, ActorSlot.OUTSIDER):
            if slot in available_slots:
                cells.append(
                    Cell(
                        actor_slot=slot,
                        channel=Channel.BY_ID.value,
                        state=StateChange.ACCESS_FIELD_RESTRICT,
                        action=Action.READ,
                    )
                )
    return cells


def build_discovery_cells(
    *,
    resource: Resource,
    declared_channels: list[DeclaredChannel] | None = None,
) -> list[Cell]:
    """Build P2 cross-channel discovery cells after BY_ID was refused for TESTER."""
    channels: list[str] = []
    if resource.collection_path:
        channels.extend([Channel.LISTING.value, Channel.OWNER_FILTER.value])
    if resource.parent_path:
        channels.extend([Channel.PARENT_EMBED.value, Channel.INCLUDE.value])
    for decl in declared_channels or []:
        channels.append(decl.name)
    return [Cell(actor_slot=ActorSlot.TESTER, channel=ch, state=StateChange.DEFAULT, action=Action.READ) for ch in channels]


def select_next_cell(
    candidates: list[Cell],
    alive_hypotheses: set[IntentHypothesis],
    measured_cells: set[Cell],
    *,
    spec_requires_auth: bool | None = None,
) -> Cell | None:
    """Pick the unmeasured cell that best splits ``alive_hypotheses`` per unit request cost."""
    best_cell: Cell | None = None
    best_score = 0.0

    for cell in candidates:
        if cell in measured_cells:
            continue
        preds = [
            predict(cell, hyp, spec_requires_auth=spec_requires_auth)
            for hyp in alive_hypotheses
        ]
        decided = [p for p in preds if p != UNKNOWN]
        distinct_outcomes = len(set(decided))
        # State cells (P1) deliberately predict UNKNOWN for OWNER_PRIVATE, so they still
        # discriminate when FIELD_PRIVATE is alive and predicts FOLLOWS_STATE.
        tests_field_private = (
            cell.state in (StateChange.ACCESS_FIELD_RESTRICT, StateChange.ACCESS_FIELD_OPEN)
            and IntentHypothesis.FIELD_PRIVATE in alive_hypotheses
            and predict(cell, IntentHypothesis.FIELD_PRIVATE, spec_requires_auth=spec_requires_auth) != UNKNOWN
        )
        if distinct_outcomes < 2 and not tests_field_private:
            continue

        # Reward cells that split OWNER_PRIVATE from allowed hypotheses and cost fewer requests.
        owner_pred = predict(cell, IntentHypothesis.OWNER_PRIVATE, spec_requires_auth=spec_requires_auth)
        splits_owner = 1.5 if (owner_pred != UNKNOWN and any(p != owner_pred for p in decided)) else 1.0
        # Slight bonus for listing/tester cells that can directly produce a refusal/exclusion anchor.
        anchor_bonus = 1.25 if cell.actor_slot == ActorSlot.TESTER else 1.0
        effective_split = max(distinct_outcomes, 1.5 if tests_field_private else 0)
        score = (effective_split * splits_owner * anchor_bonus) / max(1, cell.estimated_cost)
        if score > best_score:
            best_score = score
            best_cell = cell

    return best_cell
