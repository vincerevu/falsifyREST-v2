"""Competing authorization intent hypotheses for a resource under test."""
from __future__ import annotations

from enum import StrEnum

from falsifyrest.grid.axes import Action
from falsifyrest.substrate.models import Actor


class IntentHypothesis(StrEnum):
    OWNER_PRIVATE = "OWNER_PRIVATE"
    TENANT_SHARED = "TENANT_SHARED"
    ROLE_ENTITLED = "ROLE_ENTITLED"
    FIELD_PRIVATE = "FIELD_PRIVATE"
    PUBLIC = "PUBLIC"


ALLOWED_HYPOTHESES: frozenset[IntentHypothesis] = frozenset(
    {
        IntentHypothesis.TENANT_SHARED,
        IntentHypothesis.ROLE_ENTITLED,
        IntentHypothesis.FIELD_PRIVATE,
        IntentHypothesis.PUBLIC,
    }
)


def initial_hypotheses(
    owner: Actor,
    tester: Actor,
    *,
    spec_requires_auth: bool | None = None,
    action: Action | None = None,
) -> set[IntentHypothesis]:
    """Return the initial competing hypotheses given actor relation, OpenAPI auth and the action.

    PUBLIC is an intent about reading: a resource meant for everyone to read does not mean that anyone may change
    or delete another user's copy of it, so PUBLIC is no candidate for an authenticated write or delete.
    """
    if tester.anonymous:
        if action in (Action.WRITE, Action.DELETE):
            # The action changes data: no allowed hypothesis applies.
            return {IntentHypothesis.OWNER_PRIVATE}
        # A spec that declares authentication is a prior, not an observation: generated specs declare it on endpoints
        # the server deliberately serves to everyone, so PUBLIC stays a candidate for behaviour to refute.
        return {IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.PUBLIC}

    same_tenant = owner.tenant is not None and tester.tenant is not None and owner.tenant == tester.tenant
    different_tenant = owner.tenant is not None and tester.tenant is not None and owner.tenant != tester.tenant

    hypotheses: set[IntentHypothesis] = {
        IntentHypothesis.OWNER_PRIVATE,
        IntentHypothesis.FIELD_PRIVATE,
    }
    if action not in (Action.WRITE, Action.DELETE):
        hypotheses.add(IntentHypothesis.PUBLIC)
    if not different_tenant:
        hypotheses.add(IntentHypothesis.TENANT_SHARED)
        hypotheses.add(IntentHypothesis.ROLE_ENTITLED)
    if same_tenant:
        # Both are in the same tenant; TENANT_SHARED and ROLE_ENTITLED are primary allowed candidates.
        hypotheses.add(IntentHypothesis.TENANT_SHARED)
    return hypotheses
