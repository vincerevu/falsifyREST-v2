"""C2 rule: relevant anchors, and exoneration only on positive support."""
from __future__ import annotations

from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis, initial_hypotheses
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grid.support import supported_hypotheses
from falsifyrest.substrate.models import Actor, Anchor, Resource, ScopeEvidenceSource, Verdict
from falsifyrest.verdict.adjudicator import adjudicate_grid_evidence

RES = Resource("u-1", "admin", "/api/units/{id}", "/api/units/u-1", "/api/units", tenant="home")
ALLOWED_ALIVE = {
    IntentHypothesis.OWNER_PRIVATE,
    IntentHypothesis.TENANT_SHARED,
    IntentHypothesis.ROLE_ENTITLED,
    IntentHypothesis.FIELD_PRIVATE,
}


def _cell(slot: ActorSlot, channel: str = Channel.BY_ID.value, action: Action = Action.READ) -> Cell:
    return Cell(actor_slot=slot, channel=channel, state=StateChange.DEFAULT, action=action)


def _refusal(actor: str, source: ScopeEvidenceSource = ScopeEvidenceSource.LISTING_EXCLUSION) -> Anchor:
    return Anchor(kind=source.value, source=source, operation="GET /api/units", actor=actor, statuses=(200, 200))


def _evidence(action: Action, *, anchors: list[Anchor], cells: list[CellMeasurement], **kw) -> GridEvidence:
    primary = CellMeasurement(_cell(ActorSlot.TESTER, action=action), "viewer", CellOutcome.SHOWN, statuses=(200, 200))
    ev = GridEvidence(
        case_id="c",
        operation=f"{'GET' if action == Action.READ else 'DELETE'} /api/units/{{id}}",
        resource=RES,
        tester="viewer",
        action=action,
        primary_outcome=CellOutcome.SHOWN,
        primary_statuses=(200, 200),
        spec_requires_auth=kw.pop("spec_requires_auth", True),
        same_tenant=True,
        alive_hypotheses=set(kw.pop("alive", ALLOWED_ALIVE)),
        measurements=[primary, *cells],
        anchors=anchors,
        relevant_actors=frozenset({"viewer"}),
    )
    ev.supported_hypotheses = supported_hypotheses(ev)
    return ev


def _outsider_excluded() -> CellMeasurement:
    return CellMeasurement(
        _cell(ActorSlot.OUTSIDER, Channel.LISTING.value), "other", CellOutcome.WITHHELD, anchor=_refusal("other")
    )


def test_outsider_refusal_supports_tenant_sharing_of_a_read() -> None:
    ev = _evidence(Action.READ, anchors=[_refusal("other")], cells=[_outsider_excluded()])
    result = adjudicate_grid_evidence(ev)
    assert result.verdict == Verdict.REFUTED
    assert result.reason == "ALLOWED_INTENT_SUPPORTED:TENANT_SHARED"


def test_tenant_boundary_never_exonerates_a_delete_and_never_anchors_it() -> None:
    ev = _evidence(Action.DELETE, anchors=[_refusal("other")], cells=[_outsider_excluded()])
    assert ev.supported_hypotheses == {}
    result = adjudicate_grid_evidence(ev)
    assert result.verdict == Verdict.UNRESOLVED
    assert result.reason == "SAME_TENANT_SHARED_ACCESS"


def test_alive_but_unsupported_hypothesis_does_not_block_a_relevant_anchor() -> None:
    ev = _evidence(Action.READ, anchors=[_refusal("viewer")], cells=[], alive={IntentHypothesis.FIELD_PRIVATE})
    assert adjudicate_grid_evidence(ev).verdict == Verdict.VIOLATED


def _tester_listing(outcome: CellOutcome) -> CellMeasurement:
    return CellMeasurement(_cell(ActorSlot.TESTER, Channel.LISTING.value), "viewer", outcome, statuses=(200,))


def _lower_refused(action: Action = Action.DELETE) -> CellMeasurement:
    return CellMeasurement(
        _cell(ActorSlot.LOWER_ROLE, action=action), "guest", CellOutcome.WITHHELD,
        anchor=_refusal("guest", ScopeEvidenceSource.SERVER_REFUSAL), statuses=(403, 403),
    )


def test_lower_role_refusal_supports_role_entitlement_for_an_item_the_tester_lists() -> None:
    lower = _lower_refused()
    ev = _evidence(Action.DELETE, anchors=[lower.anchor], cells=[lower, _tester_listing(CellOutcome.SHOWN)])
    assert set(ev.supported_hypotheses) == {IntentHypothesis.ROLE_ENTITLED}
    assert adjudicate_grid_evidence(ev).verdict == Verdict.REFUTED


def test_a_role_line_alone_does_not_put_the_item_in_the_testers_scope() -> None:
    """A team lead is above the user line, yet may be limited to the team's records: without the item in the
    tester's own listing the role line entitles nothing."""
    lower = _lower_refused()
    unmeasured = _evidence(Action.DELETE, anchors=[lower.anchor], cells=[lower])
    assert IntentHypothesis.ROLE_ENTITLED not in unmeasured.supported_hypotheses
    assert adjudicate_grid_evidence(unmeasured).verdict != Verdict.REFUTED
    excluded = _evidence(Action.DELETE, anchors=[lower.anchor], cells=[lower, _tester_listing(CellOutcome.WITHHELD)])
    assert IntentHypothesis.ROLE_ENTITLED not in excluded.supported_hypotheses


def test_lower_role_not_found_is_no_role_line() -> None:
    """A lower role that only gets 404 may sit outside an undeclared scope; that does not entitle the tester."""
    lower = CellMeasurement(
        _cell(ActorSlot.LOWER_ROLE), "reader", CellOutcome.WITHHELD,
        anchor=_refusal("reader", ScopeEvidenceSource.SERVER_REFUSAL), statuses=(404, 404),
    )
    ev = _evidence(Action.READ, anchors=[lower.anchor], cells=[lower])
    assert IntentHypothesis.ROLE_ENTITLED not in ev.supported_hypotheses
    assert adjudicate_grid_evidence(ev).verdict != Verdict.REFUTED


def test_anonymous_read_is_public_only_when_the_spec_says_open() -> None:
    anon = CellMeasurement(_cell(ActorSlot.ANONYMOUS), "anonymous", CellOutcome.SHOWN, statuses=(200, 200))
    alive = {IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.PUBLIC}
    silent = _evidence(Action.READ, anchors=[], cells=[anon], alive=alive, spec_requires_auth=None)
    assert adjudicate_grid_evidence(silent).verdict == Verdict.SUSPECTED
    declared = _evidence(Action.READ, anchors=[], cells=[anon], alive=alive, spec_requires_auth=False)
    assert adjudicate_grid_evidence(declared).verdict == Verdict.REFUTED


def test_without_established_standing_an_unrefuted_allowed_intent_still_blocks() -> None:
    anon = _refusal("anonymous", ScopeEvidenceSource.SERVER_REFUSAL)
    ev = _evidence(Action.DELETE, anchors=[anon], cells=[], alive={IntentHypothesis.FIELD_PRIVATE})
    ev.relevant_actors = None
    assert adjudicate_grid_evidence(ev).verdict == Verdict.SUSPECTED
    ev.alive_hypotheses = {IntentHypothesis.OWNER_PRIVATE}
    assert adjudicate_grid_evidence(ev).verdict == Verdict.VIOLATED


def test_public_is_a_read_intent_only() -> None:
    owner, stranger = Actor("a", role="member", tenant="t1"), Actor("b", role="member", tenant="t2")
    assert IntentHypothesis.PUBLIC in initial_hypotheses(owner, stranger, action=Action.READ)
    for action in (Action.WRITE, Action.DELETE):
        assert IntentHypothesis.PUBLIC not in initial_hypotheses(owner, stranger, action=action)


def test_lower_role_served_once_is_no_role_line() -> None:
    """A lower role whose request was served (silently ignored, 2xx) was not refused by a role line."""
    lower = CellMeasurement(
        _cell(ActorSlot.LOWER_ROLE, action=Action.DELETE), "guest", CellOutcome.WITHHELD,
        anchor=_refusal("guest", ScopeEvidenceSource.SERVER_REFUSAL), statuses=(403, 200),
    )
    ev = _evidence(Action.DELETE, anchors=[lower.anchor], cells=[lower])
    assert IntentHypothesis.ROLE_ENTITLED not in ev.supported_hypotheses


def test_anonymous_write_has_no_public_intent() -> None:
    owner, anon = Actor("a", role="member", tenant="t1"), Actor("anonymous", anonymous=True)
    assert IntentHypothesis.PUBLIC in initial_hypotheses(owner, anon, action=Action.READ)
    for action in (Action.WRITE, Action.DELETE):
        assert initial_hypotheses(owner, anon, action=action) == {IntentHypothesis.OWNER_PRIVATE}
