"""C2 rule: relevant anchors, exoneration only on positive support, and the in-scope higher-role probe."""
from __future__ import annotations

from types import SimpleNamespace

from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grid.support import (
    apply_higher_role_refusal,
    higher_role_candidates,
    probe_higher_role,
    supported_hypotheses,
)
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


def test_in_scope_higher_role_refusal_anchors_the_delete() -> None:
    ev = _evidence(Action.DELETE, anchors=[_refusal("other")], cells=[_outsider_excluded()])
    refused = CellMeasurement(
        _cell(ActorSlot.HIGHER_ROLE, action=Action.DELETE),
        "member",
        CellOutcome.WITHHELD,
        anchor=_refusal("member", ScopeEvidenceSource.SERVER_REFUSAL),
    )
    apply_higher_role_refusal(ev, refused)
    ev.supported_hypotheses = supported_hypotheses(ev)
    assert IntentHypothesis.TENANT_SHARED in ev.refuted_hypotheses
    assert "member" in (ev.relevant_actors or ())
    assert adjudicate_grid_evidence(ev).verdict == Verdict.VIOLATED


def test_alive_but_unsupported_hypothesis_does_not_block_a_relevant_anchor() -> None:
    ev = _evidence(Action.READ, anchors=[_refusal("viewer")], cells=[], alive={IntentHypothesis.FIELD_PRIVATE})
    assert adjudicate_grid_evidence(ev).verdict == Verdict.VIOLATED


def test_lower_role_refusal_supports_role_entitlement() -> None:
    lower = CellMeasurement(
        _cell(ActorSlot.LOWER_ROLE, action=Action.DELETE), "guest", CellOutcome.WITHHELD,
        anchor=_refusal("guest", ScopeEvidenceSource.SERVER_REFUSAL),
    )
    ev = _evidence(Action.DELETE, anchors=[lower.anchor], cells=[lower])
    assert set(ev.supported_hypotheses) == {IntentHypothesis.ROLE_ENTITLED}
    assert adjudicate_grid_evidence(ev).verdict == Verdict.REFUTED


def test_anonymous_read_is_public_only_when_the_spec_says_open() -> None:
    anon = CellMeasurement(_cell(ActorSlot.ANONYMOUS), "anonymous", CellOutcome.SHOWN, statuses=(200, 200))
    alive = {IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.PUBLIC}
    silent = _evidence(Action.READ, anchors=[], cells=[anon], alive=alive, spec_requires_auth=None)
    assert adjudicate_grid_evidence(silent).verdict == Verdict.SUSPECTED
    declared = _evidence(Action.READ, anchors=[], cells=[anon], alive=alive, spec_requires_auth=False)
    assert adjudicate_grid_evidence(declared).verdict == Verdict.REFUTED


def test_higher_role_candidates_rank_and_tenant() -> None:
    actors = {
        "admin": Actor("admin", role="ADMIN", tenant="home"),
        "viewer": Actor("viewer", role="VIEWER", tenant="home"),
        "editor": Actor("editor", role="ORGANIZER", tenant="home"),
        "boss": Actor("boss", role="ADMIN", tenant="home"),
        "other": Actor("other", role="MANAGER", tenant="work"),
        "anonymous": Actor("anonymous", anonymous=True),
    }
    assert higher_role_candidates(actors["admin"], actors["viewer"], actors) == ["editor", "boss"]


def test_probe_skips_a_higher_role_that_cannot_read_the_object() -> None:
    reads = {"editor": False, "boss": True}
    executed: list[str] = []

    def execute(cell: Cell, *, resource: Resource, actor_name: str, **_: object) -> CellMeasurement:
        executed.append(actor_name)
        return CellMeasurement(cell, actor_name, CellOutcome.WITHHELD, anchor=_refusal(actor_name))

    executor = SimpleNamespace(
        client=SimpleNamespace(budget=SimpleNamespace(can_afford=lambda n: True)),
        runner=SimpleNamespace(
            run_read=lambda *, resource, tester, repetitions, tag: SimpleNamespace(reproduced_effect=reads[tester])
        ),
        execute=execute,
    )
    measured, refusal = probe_higher_role(
        executor, resource=RES, candidates=["editor", "boss"], action=Action.DELETE, write_changes=None,
        write_method=None,
    )
    assert executed == ["boss"]
    assert refusal is not None and refusal.actor == "boss"
    assert measured[0].detail == "HIGHER_ROLE_CANNOT_READ"


def test_without_established_standing_an_unrefuted_allowed_intent_still_blocks() -> None:
    anon = _refusal("anonymous", ScopeEvidenceSource.SERVER_REFUSAL)
    ev = _evidence(Action.DELETE, anchors=[anon], cells=[], alive={IntentHypothesis.FIELD_PRIVATE})
    ev.relevant_actors = None
    assert adjudicate_grid_evidence(ev).verdict == Verdict.SUSPECTED
    ev.alive_hypotheses = {IntentHypothesis.OWNER_PRIVATE}
    assert adjudicate_grid_evidence(ev).verdict == Verdict.VIOLATED
