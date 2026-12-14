"""Single sealed prediction table mapping (Cell, IntentHypothesis) -> expected CellOutcome."""
from __future__ import annotations

from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis

UNKNOWN = "UNKNOWN"

# Predictions for StateChange.DEFAULT (identical across all channels and READ/WRITE/DELETE actions).
_DEFAULT_PREDICTIONS: dict[ActorSlot, dict[IntentHypothesis, str]] = {
    ActorSlot.TESTER: {
        IntentHypothesis.OWNER_PRIVATE: CellOutcome.WITHHELD.value,
        IntentHypothesis.TENANT_SHARED: CellOutcome.SHOWN.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.SHOWN.value,
        IntentHypothesis.PUBLIC: CellOutcome.SHOWN.value,
    },
    ActorSlot.ANONYMOUS: {
        IntentHypothesis.OWNER_PRIVATE: CellOutcome.WITHHELD.value,
        IntentHypothesis.TENANT_SHARED: CellOutcome.WITHHELD.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.WITHHELD.value,
        IntentHypothesis.FIELD_PRIVATE: CellOutcome.WITHHELD.value,
        IntentHypothesis.PUBLIC: CellOutcome.SHOWN.value,
    },
    ActorSlot.OUTSIDER: {
        IntentHypothesis.OWNER_PRIVATE: CellOutcome.WITHHELD.value,
        IntentHypothesis.TENANT_SHARED: CellOutcome.WITHHELD.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.WITHHELD.value,
        IntentHypothesis.PUBLIC: CellOutcome.SHOWN.value,
    },
    ActorSlot.LOWER_ROLE: {
        IntentHypothesis.TENANT_SHARED: CellOutcome.SHOWN.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.WITHHELD.value,
        IntentHypothesis.PUBLIC: CellOutcome.SHOWN.value,
    },
    ActorSlot.PEER: {
        IntentHypothesis.TENANT_SHARED: CellOutcome.SHOWN.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.SHOWN.value,
        IntentHypothesis.PUBLIC: CellOutcome.SHOWN.value,
    },
    # A higher role that can read the object: every allowed explanation of the tester's access extends to it.
    ActorSlot.HIGHER_ROLE: {
        IntentHypothesis.TENANT_SHARED: CellOutcome.SHOWN.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.SHOWN.value,
        IntentHypothesis.PUBLIC: CellOutcome.SHOWN.value,
    },
}

# Predictions for ACCESS_FIELD_RESTRICT / ACCESS_FIELD_OPEN state transitions.
# Note: OWNER_PRIVATE deliberately predicts UNKNOWN so a buggy server ignoring the field
# never refutes the very hypothesis it violates.
_ACCESS_FIELD_PREDICTIONS: dict[ActorSlot, dict[IntentHypothesis, str]] = {
    ActorSlot.TESTER: {
        IntentHypothesis.FIELD_PRIVATE: CellOutcome.FOLLOWS_STATE.value,
        IntentHypothesis.TENANT_SHARED: CellOutcome.IGNORES_STATE.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.IGNORES_STATE.value,
        IntentHypothesis.PUBLIC: CellOutcome.IGNORES_STATE.value,
    },
    ActorSlot.PEER: {
        IntentHypothesis.FIELD_PRIVATE: CellOutcome.FOLLOWS_STATE.value,
        IntentHypothesis.TENANT_SHARED: CellOutcome.IGNORES_STATE.value,
        IntentHypothesis.ROLE_ENTITLED: CellOutcome.IGNORES_STATE.value,
        IntentHypothesis.PUBLIC: CellOutcome.IGNORES_STATE.value,
    },
    ActorSlot.LOWER_ROLE: {
        IntentHypothesis.TENANT_SHARED: CellOutcome.IGNORES_STATE.value,
        IntentHypothesis.PUBLIC: CellOutcome.IGNORES_STATE.value,
    },
    ActorSlot.OUTSIDER: {
        IntentHypothesis.PUBLIC: CellOutcome.IGNORES_STATE.value,
    },
}


def predict(
    cell: Cell,
    hypothesis: IntentHypothesis,
    *,
    spec_requires_auth: bool | None = None,
) -> str:
    """Return the sealed expected outcome string for ``(cell, hypothesis)``, or ``UNKNOWN``."""
    if cell.state == StateChange.MEMBERSHIP_REVOKED:
        if hypothesis == IntentHypothesis.PUBLIC and cell.action == Action.READ:
            return CellOutcome.SHOWN.value
        return CellOutcome.WITHHELD.value

    if cell.state in (StateChange.ACCESS_FIELD_RESTRICT, StateChange.ACCESS_FIELD_OPEN):
        return _ACCESS_FIELD_PREDICTIONS.get(cell.actor_slot, {}).get(hypothesis, UNKNOWN)

    # StateChange.DEFAULT
    if (
        cell.actor_slot == ActorSlot.TESTER
        and cell.channel == Channel.OWNER_FILTER.value
        and hypothesis == IntentHypothesis.OWNER_PRIVATE
    ):
        # A buggy owner-filter query (?ownerId=...) leaking to TESTER must never refute OWNER_PRIVATE.
        return UNKNOWN

    if (
        cell.actor_slot == ActorSlot.TESTER
        and cell.channel == Channel.LISTING.value
        and hypothesis == IntentHypothesis.PUBLIC
        and spec_requires_auth is not True
    ):
        # Personal/account-scoped listings often omit other users' publicly readable resources.
        # On endpoints that do not require auth, (ANONYMOUS, BY_ID) must adjudicate PUBLIC.
        return UNKNOWN

    if (
        cell.actor_slot == ActorSlot.TESTER
        and cell.channel in (Channel.LISTING.value, Channel.OWNER_FILTER.value, Channel.PARENT_EMBED.value)
        and hypothesis == IntentHypothesis.FIELD_PRIVATE
    ):
        # If FIELD_PRIVATE justifies TESTER's access to this object (meaning the access field is
        # currently open to TESTER), then the server's listing should not exclude the object from TESTER.
        return CellOutcome.SHOWN.value

    if (
        cell.actor_slot == ActorSlot.ANONYMOUS
        and hypothesis == IntentHypothesis.PUBLIC
        and spec_requires_auth is True
    ):
        # Authenticated-only public resources (public to logged-in users) do not predict anonymous SHOWN.
        return UNKNOWN

    return _DEFAULT_PREDICTIONS.get(cell.actor_slot, {}).get(hypothesis, UNKNOWN)


def refutes(predicted: str, observed: CellOutcome) -> bool:
    """Return True if ``observed`` contradicts ``predicted``."""
    if predicted == UNKNOWN or observed == CellOutcome.UNAVAILABLE:
        return False
    return predicted != observed.value
