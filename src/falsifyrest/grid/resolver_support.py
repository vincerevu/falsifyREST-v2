"""Evidence record and pure helpers shared by the grid resolver."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.grid.axes import (
    Action,
    CellOutcome,
)
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.priors.vocabulary import ADMIN_ROLE_WORDS
from falsifyrest.substrate.models import Actor, Anchor, Resource


def is_admin_actor(actor: Actor, server_role: str | None = None) -> bool:
    for role in (actor.role, server_role or ""):
        low = role.lower()
        if any(w in low for w in ADMIN_ROLE_WORDS):
            return True
    return False


SUMMARY_STUB_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "uuid",
        "_id",
        "key",
        "slug",
        "code",
        "number",
        "name",
        "title",
        "label",
        "text",
        "comment",
        "color",
        "colour",
        "country",
        "currency",
        "timezone",
        "visible",
        "active",
        "enabled",
        "archived",
        "type",
        "status",
        "parent",
        "parentid",
        "parent_id",
        "parenttitle",
        "parent_title",
        "meta",
        "metafields",
        "meta_fields",
    }
)


def is_compact_summary_stub(
    measurement: CellMeasurement,
    detail_keys: frozenset[str],
) -> bool:
    """Return True when a LISTING item is a redacted reference/dropdown summary of a richer detail object."""
    if not measurement.matched_item_keys or len(detail_keys) < 6:
        return False
    omitted_detail_keys = detail_keys - measurement.matched_item_keys
    if len(omitted_detail_keys) < 3:
        return False
    # All non-empty string values in the listing item must be basic display/selector metadata fields.
    return measurement.matched_item_string_keys.issubset(SUMMARY_STUB_KEYS)


@dataclass
class GridEvidence:
    """Complete evidence bundle emitted by the 4-axis grid for one authorization case."""

    case_id: str
    operation: str
    resource: Resource
    tester: str
    action: Action
    primary_outcome: CellOutcome
    primary_statuses: tuple[int, ...] = ()
    spec_requires_auth: bool | None = None
    same_tenant: bool = False
    tester_anonymous: bool = False
    owner_field_mismatch: bool = False
    allow_non_refusal_owner_field: bool = False
    alive_hypotheses: set[IntentHypothesis] = field(default_factory=set)
    refuted_hypotheses: set[IntentHypothesis] = field(default_factory=set)
    # Allowed hypotheses a discriminating cell positively supports (not merely left unrefuted).
    supported_hypotheses: dict[IntentHypothesis, str] = field(default_factory=dict)
    # Actors whose refusal speaks for the tester's own standing; None = every anchor counts (cross-tenant tester).
    relevant_actors: frozenset[str] | None = None
    measurements: list[CellMeasurement] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)
    evidence_tags: list[str] = field(default_factory=list)
    query: dict[str, Any] = field(default_factory=dict)
    detail: str = ""


@dataclass(frozen=True)
class CachedScopeResolution:
    alive: frozenset[IntentHypothesis]
    refuted: frozenset[IntentHypothesis]
    anchors: tuple[Anchor, ...]
    measurements: tuple[CellMeasurement, ...]
