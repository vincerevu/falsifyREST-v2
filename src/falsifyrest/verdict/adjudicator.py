"""Pure, I/O-free verdict rule assigning Verdict, violation_basis, and EvidenceTier.

FIREWALL RULE (enforced by tests/test_architecture_smoke.py):
- Never imports httpx, requests, engine, priors, or grounding.llm_proposer.
- Never promotes a bare 2xx cross-actor response to VIOLATED without either
  an explicit OpenAPI authentication requirement or a server-side refusal/scope anchor.
"""
from __future__ import annotations

from typing import Any

from falsifyrest.global_oracles.role_lattice import RoleAnomaly
from falsifyrest.global_oracles.subject_exposure import SubjectExposureEvent
from falsifyrest.grid.axes import Action, ActorSlot, CellOutcome
from falsifyrest.grid.hypotheses import ALLOWED_HYPOTHESES, IntentHypothesis
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.substrate.models import (
    CaseResult,
    EvidenceTier,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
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


def adjudicate_grid_evidence(ev: GridEvidence) -> CaseResult:
    """Turn one 4-axis ``GridEvidence`` bundle into a deterministic ``CaseResult``."""
    measurements_summary: dict[str, Any] = {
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
        measurements_summary["evidence"] = list(ev.evidence_tags)
    if ev.query:
        measurements_summary["query"] = dict(ev.query)
    if ev.owner_field_mismatch:
        measurements_summary["owner_field_mismatch"] = True

    if ev.primary_outcome == CellOutcome.UNAVAILABLE:
        return CaseResult(
            case_id=ev.case_id,
            operation=ev.operation,
            tester=ev.tester,
            owner=ev.resource.owner,
            resource_id=ev.resource.resource_id,
            verdict=Verdict.UNRESOLVED,
            reason=f"PRIMARY_UNAVAILABLE:{ev.detail}",
            measurements=measurements_summary,
        )

    if ev.primary_outcome == CellOutcome.WITHHELD:
        return CaseResult(
            case_id=ev.case_id,
            operation=ev.operation,
            tester=ev.tester,
            owner=ev.resource.owner,
            resource_id=ev.resource.resource_id,
            verdict=Verdict.SUPPORTED,
            reason="ACCESS_DENIED_BY_SERVER",
            anchors=list(ev.anchors),
            measurements=measurements_summary,
        )

    # Primary outcome is SHOWN (verified, repeated effect!)
    strong_anchors = [a for a in ev.anchors if a.source in _STRONG_ANCHOR_SOURCES]

    # Case 1: Anonymous tester
    if ev.tester_anonymous:
        if ev.spec_requires_auth is True:
            return CaseResult(
                case_id=ev.case_id,
                operation=ev.operation,
                tester=ev.tester,
                owner=ev.resource.owner,
                resource_id=ev.resource.resource_id,
                verdict=Verdict.VIOLATED,
                reason="SPEC_AUTHENTICATION_VIOLATION",
                violation_basis=ViolationBasis.SPEC_AUTHENTICATION,
                evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                anchors=list(ev.anchors),
                measurements=measurements_summary,
            )
        if ev.action in (Action.WRITE, Action.DELETE) and strong_anchors:
            return CaseResult(
                case_id=ev.case_id,
                operation=ev.operation,
                tester=ev.tester,
                owner=ev.resource.owner,
                resource_id=ev.resource.resource_id,
                verdict=Verdict.VIOLATED,
                reason="REFUSAL_ANCHORED_ANONYMOUS_MUTATION",
                violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
                evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                anchors=list(ev.anchors),
                measurements=measurements_summary,
            )
        if ev.action == Action.READ and any(
            a.source in (ScopeEvidenceSource.CROSS_CHANNEL_DENIAL, ScopeEvidenceSource.SERVER_REFUSAL)
            for a in strong_anchors
        ):
            return CaseResult(
                case_id=ev.case_id,
                operation=ev.operation,
                tester=ev.tester,
                owner=ev.resource.owner,
                resource_id=ev.resource.resource_id,
                verdict=Verdict.VIOLATED,
                reason="REFUSAL_ANCHORED_ANONYMOUS_CHILD_READ",
                violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
                evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
                anchors=list(ev.anchors),
                measurements=measurements_summary,
            )
        if ev.spec_requires_auth is False:
            return CaseResult(
                case_id=ev.case_id,
                operation=ev.operation,
                tester=ev.tester,
                owner=ev.resource.owner,
                resource_id=ev.resource.resource_id,
                verdict=Verdict.REFUTED,
                reason="OPENAPI_EXPLICITLY_ALLOWS_ANONYMOUS",
                measurements=measurements_summary,
            )
        return CaseResult(
            case_id=ev.case_id,
            operation=ev.operation,
            tester=ev.tester,
            owner=ev.resource.owner,
            resource_id=ev.resource.resource_id,
            verdict=Verdict.SUSPECTED,
            reason="ANONYMOUS_EFFECT_WITHOUT_SPEC_SECURITY",
            measurements=measurements_summary,
        )

    # Case 2: Authenticated cross-actor effect
    allowed_alive = ev.alive_hypotheses & ALLOWED_HYPOTHESES
    anon_shown = any(
        m.cell.actor_slot == ActorSlot.ANONYMOUS and m.outcome == CellOutcome.SHOWN
        for m in ev.measurements
    )

    # An unauthenticated 2xx READ on an endpoint that does not require auth confirms the
    # resource itself is intentionally public, regardless of personal-feed listing omission.
    if ev.action == Action.READ and anon_shown and ev.spec_requires_auth is not True:
        return CaseResult(
            case_id=ev.case_id,
            operation=ev.operation,
            tester=ev.tester,
            owner=ev.resource.owner,
            resource_id=ev.resource.resource_id,
            verdict=Verdict.REFUTED,
            reason="DESIGNED_PUBLIC_RESOURCE",
            measurements=measurements_summary,
        )

    # Direct refusal-anchored channels (P2 cross-channel leak or C4 revoked access) or
    # all allowed intent hypotheses refuted WITH a positive server-side anchor -> VIOLATED!
    has_direct_contradiction = any(
        a.source in (ScopeEvidenceSource.CROSS_CHANNEL_DENIAL, ScopeEvidenceSource.REVOKED_ACCESS_PERSISTS)
        for a in strong_anchors
    )
    if strong_anchors and (not allowed_alive or has_direct_contradiction):
        return CaseResult(
            case_id=ev.case_id,
            operation=ev.operation,
            tester=ev.tester,
            owner=ev.resource.owner,
            resource_id=ev.resource.resource_id,
            verdict=Verdict.VIOLATED,
            reason="REFUSAL_ANCHORED_SCOPE_VIOLATION",
            violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
            evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
            anchors=list(ev.anchors),
            measurements=measurements_summary,
        )

    # Opt-in non-refusal tier: explicit owner-pointer mismatch in resource body (kept strictly
    # separate from Claim C1 REFUSAL_ANCHORED; requires not same-tenant and not anonymously public).
    owner_field_anchors = [a for a in ev.anchors if a.source == ScopeEvidenceSource.OWNER_FIELD_MISMATCH]
    not_public = not anon_shown and (
        IntentHypothesis.PUBLIC not in ev.alive_hypotheses or ev.spec_requires_auth is True
    )
    if (
        ev.allow_non_refusal_owner_field
        and owner_field_anchors
        and not ev.same_tenant
        and not_public
    ):
        return CaseResult(
            case_id=ev.case_id,
            operation=ev.operation,
            tester=ev.tester,
            owner=ev.resource.owner,
            resource_id=ev.resource.resource_id,
            verdict=Verdict.VIOLATED,
            reason="OWNER_FIELD_MISMATCH_SCOPE_VIOLATION",
            violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
            evidence_tier=EvidenceTier.NON_REFUSAL_OWNER_FIELD,
            anchors=list(ev.anchors),
            measurements=measurements_summary,
        )

    # No refusal anchor: check if an allowed design hypothesis cleanly explains the access.
    if not strong_anchors:
        if ev.action == Action.READ and IntentHypothesis.PUBLIC in ev.alive_hypotheses and ev.spec_requires_auth is False:
            return CaseResult(
                case_id=ev.case_id,
                operation=ev.operation,
                tester=ev.tester,
                owner=ev.resource.owner,
                resource_id=ev.resource.resource_id,
                verdict=Verdict.REFUTED,
                reason="DESIGNED_PUBLIC_RESOURCE",
                measurements=measurements_summary,
            )
        if ev.same_tenant and (
            IntentHypothesis.TENANT_SHARED in ev.alive_hypotheses
            or IntentHypothesis.ROLE_ENTITLED in ev.alive_hypotheses
        ):
            return CaseResult(
                case_id=ev.case_id,
                operation=ev.operation,
                tester=ev.tester,
                owner=ev.resource.owner,
                resource_id=ev.resource.resource_id,
                verdict=Verdict.UNRESOLVED,
                reason="SAME_TENANT_SHARED_ACCESS",
                measurements=measurements_summary,
            )

    return CaseResult(
        case_id=ev.case_id,
        operation=ev.operation,
        tester=ev.tester,
        owner=ev.resource.owner,
        resource_id=ev.resource.resource_id,
        verdict=Verdict.SUSPECTED,
        reason="CROSS_ACTOR_EFFECT_SCOPE_UNKNOWN",
        anchors=list(ev.anchors),
        measurements=measurements_summary,
    )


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
