"""Pure, I/O-free verdict rule assigning Verdict, violation_basis, and EvidenceTier.

FIREWALL RULE (enforced by tests/test_architecture_smoke.py):
- Never imports httpx, requests, engine, priors, or grounding.llm_proposer.
- Never promotes a bare 2xx cross-actor response to VIOLATED without either
  an explicit OpenAPI authentication requirement or a server-side refusal/scope anchor.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from falsifyrest.global_oracles.object_exposure import ObjectExposureEvent
from falsifyrest.global_oracles.role_lattice import RoleAnomaly
from falsifyrest.global_oracles.subject_exposure import SubjectExposureEvent
from falsifyrest.grid.axes import Action, ActorSlot, CellOutcome
from falsifyrest.grid.hypotheses import ALLOWED_HYPOTHESES, IntentHypothesis
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    EvidenceTier,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
    access_signature,
    signature_marks_public,
)

_STRONG_ANCHOR_SOURCES = frozenset(
    {
        ScopeEvidenceSource.LISTING_EXCLUSION,
        ScopeEvidenceSource.SERVER_REFUSAL,
        ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
        ScopeEvidenceSource.STATE_RESTRICTION,
        ScopeEvidenceSource.REVOKED_ACCESS_PERSISTS,
        ScopeEvidenceSource.FIELD_CHANNEL_DENIAL,
    }
)


def _grid_summary(ev: GridEvidence) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "action": ev.action.value,
        "primary_outcome": ev.primary_outcome.value,
        "primary_statuses": list(ev.primary_statuses),
        "cells_measured": len(ev.measurements),
        "alive_hypotheses": sorted(h.value for h in ev.alive_hypotheses),
        "refuted_hypotheses": sorted(h.value for h in ev.refuted_hypotheses),
        "same_tenant": ev.same_tenant,
        "spec_requires_auth": ev.spec_requires_auth,
    }
    if ev.evidence_tags:
        summary["evidence"] = list(ev.evidence_tags)
    if ev.query:
        summary["query"] = dict(ev.query)
    if ev.relevant_actors is not None:
        summary["relevant_actors"] = sorted(ev.relevant_actors)
    if ev.supported_hypotheses:
        summary["supported_hypotheses"] = {h.value: why for h, why in sorted(ev.supported_hypotheses.items())}
    # Every measured cell, so a verdict rule can be replayed offline on the recorded evidence.
    summary["cells"] = [
        f"{m.cell.actor_slot.value}:{m.cell.channel}:{m.cell.state.value}:{m.cell.action.value}:{m.actor}:{m.outcome.value}"
        for m in ev.measurements
    ]
    if ev.owner_field_mismatch:
        summary["owner_field_mismatch"] = True
    return summary


def _verdict(
    ev: GridEvidence,
    verdict: Verdict,
    reason: str,
    *,
    basis: ViolationBasis | None = None,
    tier: EvidenceTier | None = None,
    with_anchors: bool = False,
) -> CaseResult:
    extra: dict[str, Any] = {}
    if basis is not None:
        extra["violation_basis"] = basis
    if tier is not None:
        extra["evidence_tier"] = tier
    if with_anchors:
        extra["anchors"] = list(ev.anchors)
    return CaseResult(
        case_id=ev.case_id,
        operation=ev.operation,
        tester=ev.tester,
        owner=ev.resource.owner,
        resource_id=ev.resource.resource_id,
        verdict=verdict,
        reason=reason,
        measurements=_grid_summary(ev),
        **extra,
    )


def _violated(ev: GridEvidence, reason: str, tier: EvidenceTier = EvidenceTier.REFUSAL_ANCHORED,
              basis: ViolationBasis = ViolationBasis.BEHAVIORAL_SCOPE) -> CaseResult:
    return _verdict(ev, Verdict.VIOLATED, reason, basis=basis, tier=tier, with_anchors=True)


def _anonymous_verdict(ev: GridEvidence, strong: list[Any]) -> CaseResult:
    """A credential-free tester produced the effect."""
    # The spec's authentication requirement anchors a change on its own, but a read only once behaviour has refuted
    # PUBLIC: a generated spec can declare authentication on an endpoint the server deliberately serves to everyone.
    if ev.spec_requires_auth is True and (
        ev.action != Action.READ or IntentHypothesis.PUBLIC not in ev.alive_hypotheses
    ):
        return _violated(ev, "SPEC_AUTHENTICATION_VIOLATION", basis=ViolationBasis.SPEC_AUTHENTICATION)
    if ev.action in (Action.WRITE, Action.DELETE) and strong:
        return _violated(ev, "REFUSAL_ANCHORED_ANONYMOUS_MUTATION")
    refusals = (ScopeEvidenceSource.CROSS_CHANNEL_DENIAL, ScopeEvidenceSource.SERVER_REFUSAL)
    if ev.action == Action.READ and any(a.source in refusals for a in strong):
        return _violated(ev, "REFUSAL_ANCHORED_ANONYMOUS_CHILD_READ")
    if ev.spec_requires_auth is False:
        return _verdict(ev, Verdict.REFUTED, "OPENAPI_EXPLICITLY_ALLOWS_ANONYMOUS")
    if ev.spec_requires_auth is True:
        return _verdict(ev, Verdict.SUSPECTED, "ANONYMOUS_READ_SPEC_AUTH_PUBLIC_NOT_REFUTED")
    return _verdict(ev, Verdict.SUSPECTED, "ANONYMOUS_EFFECT_WITHOUT_SPEC_SECURITY")


def _authenticated_verdict(ev: GridEvidence, strong: list[Any]) -> CaseResult:
    """An authenticated non-owner produced the effect."""
    allowed_alive = ev.alive_hypotheses & ALLOWED_HYPOTHESES
    anon_shown = any(
        m.cell.actor_slot == ActorSlot.ANONYMOUS and m.outcome == CellOutcome.SHOWN for m in ev.measurements
    )
    # An unauthenticated 2xx READ on an endpoint the spec declares open confirms the resource itself is
    # intentionally public. A spec that is silent proves nothing: an anonymous read is also what a missing
    # authentication check looks like.
    if ev.action == Action.READ and anon_shown and ev.spec_requires_auth is False:
        return _verdict(ev, Verdict.REFUTED, "DESIGNED_PUBLIC_RESOURCE")

    # Only a refusal that speaks for the tester's own standing anchors the case (the tester, a same-standing
    # peer, an in-scope higher role); a refusal of an outsider is the tenant boundary, not a restriction on the tester.
    direct = (ScopeEvidenceSource.CROSS_CHANNEL_DENIAL, ScopeEvidenceSource.REVOKED_ACCESS_PERSISTS)
    if ev.relevant_actors is None:
        # No standing was established (cross-tenant tester, sub-action and association cases): an anchor only
        # counts once every allowed explanation is refuted, or when it is direct.
        if strong and (not allowed_alive or any(a.source in direct for a in strong)):
            return _violated(ev, "REFUSAL_ANCHORED_SCOPE_VIOLATION")
        relevant: list[Any] = []
    else:
        relevant = [a for a in strong if a.actor in ev.relevant_actors]
    if any(a.source in direct for a in relevant):
        return _violated(ev, "REFUSAL_ANCHORED_SCOPE_VIOLATION")
    # An allowed intent is exonerating only when a discriminating cell supports it, not when nothing refuted it.
    supported = sorted(h.value for h in ev.supported_hypotheses if h in allowed_alive)
    if supported:
        return _verdict(ev, Verdict.REFUTED, f"ALLOWED_INTENT_SUPPORTED:{'+'.join(supported)}", with_anchors=True)
    if relevant:
        return _violated(ev, "REFUSAL_ANCHORED_SCOPE_VIOLATION")

    # Opt-in non-refusal tier: explicit owner-pointer mismatch in the resource body (kept strictly
    # separate from REFUSAL_ANCHORED; requires not same-tenant and not anonymously public).
    owner_field = any(a.source == ScopeEvidenceSource.OWNER_FIELD_MISMATCH for a in ev.anchors)
    not_public = not anon_shown and (
        IntentHypothesis.PUBLIC not in ev.alive_hypotheses or ev.spec_requires_auth is True
    )
    if ev.allow_non_refusal_owner_field and owner_field and not ev.same_tenant and not_public:
        return _violated(ev, "OWNER_FIELD_MISMATCH_SCOPE_VIOLATION", tier=EvidenceTier.NON_REFUSAL_OWNER_FIELD)

    # No refusal that speaks for the tester: an allowed design hypothesis may explain the access cleanly.
    if not relevant and (ev.relevant_actors is not None or not strong):
        alive = ev.alive_hypotheses
        if ev.action == Action.READ and IntentHypothesis.PUBLIC in alive and ev.spec_requires_auth is False:
            return _verdict(ev, Verdict.REFUTED, "DESIGNED_PUBLIC_RESOURCE")
        if ev.same_tenant and (IntentHypothesis.TENANT_SHARED in alive or IntentHypothesis.ROLE_ENTITLED in alive):
            return _verdict(ev, Verdict.UNRESOLVED, "SAME_TENANT_SHARED_ACCESS")
    return _verdict(ev, Verdict.SUSPECTED, "CROSS_ACTOR_EFFECT_SCOPE_UNKNOWN", with_anchors=True)


def _known_access(ev: GridEvidence) -> dict[str, dict[str, str]]:
    """Protection status of every object the evidence names: what the cells recorded, else the case resource's
    own body."""
    known: dict[str, dict[str, str]] = {}
    if ev.resource.item_path:
        known[ev.resource.item_path] = access_signature(ev.resource.body, ev.resource.owner)
    for m in ev.measurements:
        known.update(m.instance_access)
    return known


def _anchor_instances(ev: GridEvidence, anchor: Anchor) -> tuple[str, ...]:
    """The objects the cell that produced ``anchor`` acted on (empty when no cell recorded them)."""
    for m in ev.measurements:
        if m.anchor is not None and m.anchor == anchor and m.instances:
            return m.instances
    return ()


def anchor_on_treated_object(ev: GridEvidence, anchor: Anchor) -> bool:
    """P1: whether ``anchor`` speaks for the object the primary cell acted on.

    It does when the refusal is about that very object, or about a sibling whose owner copy states the same
    protection: the same owner, equal values on every access field both copies carry, and no public marker on the
    treated object the anchored one lacks. An anchor naming no object, or evidence recorded without objects, is
    left as it was."""
    treated = ev.measurements[0].instances if ev.measurements else ()
    anchored_on = _anchor_instances(ev, anchor)
    if not treated or not anchored_on or set(anchored_on) & set(treated):
        return True
    known = _known_access(ev)
    return all(_same_protection(known.get(a), known, treated) for a in anchored_on)


def _same_protection(anchored: dict[str, str] | None, known: dict[str, dict[str, str]], treated: tuple[str, ...]) -> bool:
    if anchored is None:
        return False
    for path in treated:
        sig = known.get(path)
        if sig is None or any(sig[k] != anchored[k] for k in sig.keys() & anchored.keys()):
            return False
        if signature_marks_public(sig) and not signature_marks_public(anchored):
            return False
    return True


def _adjudicate_shown(ev: GridEvidence) -> CaseResult:
    strong = [a for a in ev.anchors if a.source in _STRONG_ANCHOR_SOURCES]
    if ev.tester_anonymous:
        return _anonymous_verdict(ev, strong)
    return _authenticated_verdict(ev, strong)


def adjudicate_grid_evidence(ev: GridEvidence) -> CaseResult:
    """Turn one 4-axis ``GridEvidence`` bundle into a deterministic ``CaseResult``."""
    if ev.primary_outcome == CellOutcome.UNAVAILABLE:
        return _verdict(ev, Verdict.UNRESOLVED, f"PRIMARY_UNAVAILABLE:{ev.detail}")
    if ev.primary_outcome == CellOutcome.WITHHELD:
        return _verdict(ev, Verdict.SUPPORTED, "ACCESS_DENIED_BY_SERVER", with_anchors=True)
    result = _adjudicate_shown(ev)
    if result.verdict != Verdict.VIOLATED:
        return result
    kept = [a for a in ev.anchors if anchor_on_treated_object(ev, a)]
    if len(kept) == len(ev.anchors):
        return result
    # P1: a VIOLATED verdict must stand on refusals of the object the tester acted on (or of a sibling shown to be
    # protected alike); one that only stood on another object's refusal is sent to review.
    narrowed = _adjudicate_shown(replace(ev, anchors=kept))
    if narrowed.verdict == Verdict.VIOLATED:
        return narrowed
    return _verdict(ev, Verdict.SUSPECTED, "ANCHOR_OBJECT_MISMATCH", with_anchors=True)


def adjudicate_role_anomaly(anomaly: RoleAnomaly) -> CaseResult:
    """Adjudicate one passive Role Lattice anomaly (requires >= 2 refusals for VIOLATED)."""
    case_id = f"role:{anomaly.kind}:{anomaly.operation}:{anomaly.allowed_group}"
    measurements = {
        "kind": anomaly.kind,
        "tenant": anomaly.tenant,
        "allowed_group": anomaly.allowed_group,
        "refused_group": anomaly.refused_group,
        "witness_operations": list(anomaly.witness_operations),
        "repeated_refusals": anomaly.repeated_refusals,
    }
    if anomaly.repeated_refusals >= 2:
        tier = (
            EvidenceTier.ROLE_CONCEPT_SPLIT
            if anomaly.kind == "ROLE_CONCEPT_SPLIT"
            else EvidenceTier.REFUSAL_ANCHORED
        )
        return CaseResult(
            case_id=case_id,
            operation=anomaly.operation,
            tester=anomaly.tester_actor,
            verdict=Verdict.VIOLATED,
            reason=anomaly.kind,
            violation_basis=ViolationBasis.ROLE_REFUSAL,
            evidence_tier=tier,
            anchors=[anomaly.anchor],
            measurements=measurements,
        )
    return CaseResult(
        case_id=case_id,
        operation=anomaly.operation,
        tester=anomaly.tester_actor,
        verdict=Verdict.SUSPECTED,
        reason=f"{anomaly.kind}_SINGLE_REFUSAL",
        anchors=[anomaly.anchor],
        measurements=measurements,
    )


def adjudicate_subject_exposure(event: SubjectExposureEvent) -> CaseResult:
    """Adjudicate one passive Subject Exposure event (keeps non-refusal findings in their own tier)."""
    case_id = f"subject:{event.operation}:{event.tester}:{event.subject_actor}:{event.field_name}"
    measurements = {
        "subject_actor": event.subject_actor,
        "field_name": event.field_name,
        "exposure_count": event.exposure_count,
        "refusal_anchored": event.refusal_anchored,
    }
    if event.refusal_anchored:
        return CaseResult(
            case_id=case_id,
            operation=event.operation,
            tester=event.tester,
            owner=event.subject_actor,
            verdict=Verdict.VIOLATED,
            reason="FIELD_CHANNEL_DENIAL",
            violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
            evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
            anchors=[event.anchor],
            measurements=measurements,
        )
    if event.exposure_count >= 2:
        return CaseResult(
            case_id=case_id,
            operation=event.operation,
            tester=event.tester,
            owner=event.subject_actor,
            verdict=Verdict.VIOLATED,
            reason="SUBJECT_SCOPED_EXPOSURE",
            violation_basis=ViolationBasis.SUBJECT_SCOPE,
            evidence_tier=EvidenceTier.NON_REFUSAL_SUBJECT_SCOPED,
            anchors=[event.anchor],
            measurements=measurements,
        )
    return CaseResult(
        case_id=case_id,
        operation=event.operation,
        tester=event.tester,
        owner=event.subject_actor,
        verdict=Verdict.SUSPECTED,
        reason="SUBJECT_SCOPED_EXPOSURE_SINGLE_OBSERVATION",
        anchors=[event.anchor],
        measurements=measurements,
    )


def adjudicate_object_exposure(event: ObjectExposureEvent) -> CaseResult:
    """An object refused by id yet returned by another read is a refusal-anchored scope violation."""
    res = event.resource
    return CaseResult(
        case_id=f"object:{event.operation}:{res.item_path}:{event.tester}",
        operation=event.operation,
        tester=event.tester,
        owner=res.owner,
        resource_id=res.resource_id,
        verdict=Verdict.VIOLATED,
        reason="REFUSAL_ANCHORED_OBJECT_EXPOSURE",
        violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
        evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
        anchors=[event.anchor],
        measurements={
            "action": "READ",
            "refused_operation": event.refused_operation,
            "refused_item": res.item_path,
            "exposure_count": event.exposure_count,
            "shared_values": event.shared_values,
        },
    )



@dataclass(frozen=True)
class StageProbeEvidence:
    """One stage-level experiment outside the 4-axis grid, as the verdict rule sees it.

    The stages run the requests and record what they measured; only this module turns that into a verdict.
    ``kind`` is NOAUTH, CROSS_PARENT_SWAP, QUERY_FK_READ or FK_INJECTION.
    """

    kind: str
    case_id: str
    operation: str
    tester: str
    reproduced: bool  # the treatment effect held on every repetition (and matched the owner control, if any)
    owner: str | None = None
    resource_id: str | None = None
    anchor: Anchor | None = None  # refusal speaking for the tester's standing (unused for NOAUTH)
    spec_requires_auth: bool | None = None
    explicit_security: bool = False  # NOAUTH: the operation itself states its security requirement
    uniform_non_subject: bool = False  # NOAUTH: anonymous saw what every actor saw, with no seeded id or identity
    # NOAUTH, M4: the operation's requirement is the spec-wide generator default, so it is a prior and no anchor.
    spec_security_default: bool = False
    # NOAUTH, M3: the declared requirement is a prior; VIOLATED also needs ``anonymous_refusal``, an observed
    # anonymous 401/403 on a comparable read.
    require_observed_refusal: bool = False
    anonymous_refusal: Anchor | None = None
    statuses: tuple[int, ...] = ()
    measurements: dict[str, Any] = field(default_factory=dict)


_STAGE_REASONS: dict[str, str] = {
    "CROSS_PARENT_SWAP": "REFUSAL_ANCHORED_CROSS_PARENT_SWAP",
    "QUERY_FK_READ": "REFUSAL_ANCHORED_QUERY_FK_READ",
    "FK_INJECTION": "REFUSAL_ANCHORED_CROSS_SCOPE_FK_INJECTION",
}


def _noauth_verdict(ev: StageProbeEvidence, base: dict[str, Any]) -> CaseResult | None:
    if ev.spec_requires_auth is not True:
        return None
    # Sent to review, on evidence alone: the security requirement is inherited, not stated, and every caller,
    # anonymous or not, got the same content, which carries no record or principal. Such content may be a public
    # service page or a leak; the path name does not decide which.
    # Whether the requirement is inherited or repeated on every operation by a generator, a declaration cannot tell a
    # public page from a leak when every caller is served the same content naming no restricted record or principal.
    if ev.uniform_non_subject:
        return CaseResult(**base, verdict=Verdict.SUSPECTED, reason="ANONYMOUS_UNIFORM_NON_SUBJECT_CONTENT")
    # A requirement every operation carries alike cannot tell the operations the server protects from those it
    # serves to everyone; it stays a prior, as on the grid path.
    if ev.spec_security_default:
        return CaseResult(**base, verdict=Verdict.SUSPECTED, reason="SPEC_AUTHENTICATION_DEFAULT_PRIOR")
    if ev.require_observed_refusal and ev.anonymous_refusal is None:
        return CaseResult(**base, verdict=Verdict.SUSPECTED, reason="SPEC_AUTHENTICATION_NOT_OBSERVED")
    anchor = Anchor(
        kind="SPEC_AUTHENTICATION",
        source=None,
        operation=ev.operation,
        actor=ev.tester,
        statuses=ev.statuses,
        detail="Anonymous 2xx effect on OpenAPI auth-required endpoint",
    )
    return CaseResult(
        **base,
        verdict=Verdict.VIOLATED,
        reason="SPEC_AUTHENTICATION_VIOLATION",
        violation_basis=ViolationBasis.SPEC_AUTHENTICATION,
        evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
        anchors=[anchor] if ev.anonymous_refusal is None else [anchor, ev.anonymous_refusal],
    )


def adjudicate_stage_probe(ev: StageProbeEvidence) -> CaseResult | None:
    """Verdict for one stage-level experiment; ``None`` when the measurement supports no case at all."""
    if not ev.reproduced:
        return None
    base: dict[str, Any] = {
        "case_id": ev.case_id,
        "operation": ev.operation,
        "tester": ev.tester,
        "owner": ev.owner,
        "resource_id": ev.resource_id,
        "measurements": dict(ev.measurements),
    }
    if ev.kind == "NOAUTH":
        return _noauth_verdict(ev, base)
    reason = _STAGE_REASONS.get(ev.kind)
    if reason is None or ev.anchor is None or ev.anchor.source not in _STRONG_ANCHOR_SOURCES:
        return None
    return CaseResult(
        **base,
        verdict=Verdict.VIOLATED,
        reason=reason,
        violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
        evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
        anchors=[ev.anchor],
    )


_ROUTE_REFUSAL_SOURCES = frozenset({ScopeEvidenceSource.SERVER_REFUSAL, ScopeEvidenceSource.CROSS_CHANNEL_DENIAL})


def _template_path(operation: str) -> str:
    return operation.partition(" ")[2].rstrip("/") or "/"


def is_cross_route_read(case: CaseResult) -> bool:
    """A VIOLATED read whose anchors are all route refusals on another operation's item route (``.../{param}``):
    a listing or other channel returned what a detail route refused. Any other anchor (listing exclusion, spec,
    role, owner field) keeps the case out."""
    if case.verdict != Verdict.VIOLATED or not case.operation.upper().startswith("GET ") or not case.anchors:
        return False
    if any(a.source not in _ROUTE_REFUSAL_SOURCES for a in case.anchors):
        return False
    own = _template_path(case.operation)
    for a in case.anchors:
        path = _template_path(a.operation)
        if path == own or not path.endswith("}"):
            return False
    return True


def downgrade_cross_route_reads(cases: list[CaseResult]) -> list[CaseResult]:
    """M6 (reference only): every cross-route read becomes SUSPECTED; the other cases are returned unchanged."""
    out: list[CaseResult] = []
    for case in cases:
        if is_cross_route_read(case):
            case = CaseResult(
                case_id=case.case_id, operation=case.operation, tester=case.tester, owner=case.owner,
                resource_id=case.resource_id, verdict=Verdict.SUSPECTED, reason="CROSS_ROUTE_REFUSAL_ONLY",
                measurements=dict(case.measurements), anchors=list(case.anchors),
            )
        out.append(case)
    return out
