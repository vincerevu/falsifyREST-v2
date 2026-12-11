"""Deterministic confidence scoring and finding grouping."""
from __future__ import annotations

from collections import defaultdict

from falsifyrest.substrate.models import Anchor, CaseResult, EvidenceTier, Finding, Verdict, ViolationBasis

# Uncalibrated ranking weights: clamp(35B + 25R + 20P + 15C + 5X - 20K, 0, 100)
W_BEHAVIOR = 35
W_RELATION = 25
W_RESTRICTION = 20
W_REPRODUCTION = 15
W_EXCEPTION_EXCLUDED = 5
W_COUNTEREVIDENCE = 20


def score_case(case: CaseResult) -> int:
    """Compute a deterministic 0..100 confidence score for one ``CaseResult``."""
    if case.verdict in (Verdict.SUPPORTED, Verdict.REFUTED, Verdict.UNRESOLVED):
        return 0

    b = 1  # Verified effect / exposure / role inversion
    r = 1 if (case.owner or case.measurements.get("tenant") or case.tester == "anonymous") else 0
    p = 1 if case.anchors else 0

    statuses = case.measurements.get("primary_statuses") or []
    repeated_ref = case.measurements.get("repeated_refusals", 0)
    exp_count = case.measurements.get("exposure_count", 0)
    c = 1 if (len(statuses) >= 2 or repeated_ref >= 2 or exp_count >= 2) else 0

    refuted = case.measurements.get("refuted_hypotheses") or []
    x = 1 if (refuted or case.violation_basis == ViolationBasis.SPEC_AUTHENTICATION) else 0

    alive = set(case.measurements.get("alive_hypotheses") or [])
    k = 1 if (case.verdict == Verdict.SUSPECTED and bool(alive - {"OWNER_PRIVATE"})) else 0

    raw = (
        W_BEHAVIOR * b
        + W_RELATION * r
        + W_RESTRICTION * p
        + W_REPRODUCTION * c
        + W_EXCEPTION_EXCLUDED * x
        - W_COUNTEREVIDENCE * k
    )
    return max(0, min(100, raw))


def score_cases(cases: list[CaseResult]) -> list[CaseResult]:
    """Attach confidence scores in place and return the list."""
    for case in cases:
        case.confidence = score_case(case)
    return cases


def group_findings(
    cases: list[CaseResult],
    *,
    min_confidence: int = 60,
    include_suspected: bool = False,
) -> list[Finding]:
    """Group qualifying cases by (operation, tester, verdict, basis) into concise ``Finding`` objects."""
    score_cases(cases)
    allowed_verdicts = {Verdict.VIOLATED, Verdict.SUSPECTED} if include_suspected else {Verdict.VIOLATED}

    buckets: dict[tuple[str, str, Verdict, ViolationBasis], list[CaseResult]] = defaultdict(list)
    for case in cases:
        if case.verdict not in allowed_verdicts:
            continue
        if case.confidence < min_confidence:
            continue
        basis = case.violation_basis or ViolationBasis.BEHAVIORAL_SCOPE
        buckets[(case.operation, case.tester, case.verdict, basis)].append(case)

    findings: list[Finding] = []
    for idx, ((operation, tester, verdict, basis), group) in enumerate(
        sorted(buckets.items(), key=lambda kv: (-max(c.confidence for c in kv[1]), kv[0][0], kv[0][1])),
        start=1,
    ):
        top = max(group, key=lambda c: c.confidence)
        tier = top.evidence_tier or EvidenceTier.REFUSAL_ANCHORED
        dedup_anchors: list[Anchor] = []
        seen_anchor_keys: set[tuple[str, str, str, tuple[int, ...]]] = set()
        for c in group:
            for a in c.anchors:
                ak = (a.kind, a.source.value if a.source else "", a.operation, a.statuses)
                if ak not in seen_anchor_keys:
                    seen_anchor_keys.add(ak)
                    dedup_anchors.append(a)

        findings.append(
            Finding(
                finding_id=f"F-{idx:03d}",
                title=f"{basis.value} on {operation} (tester={tester})",
                operation=operation,
                tester=tester,
                owner=top.owner,
                verdict=verdict,
                violation_basis=basis,
                evidence_tier=tier,
                confidence=top.confidence,
                case_ids=[c.case_id for c in group],
                anchors=dedup_anchors,
                summary=top.reason,
            )
        )
    return findings


def ablation_summary(cases: list[CaseResult]) -> dict[str, dict[str, int]]:
    """Compute offline oracle-ablation counts across 6 oracle configurations with 0 extra HTTP requests."""

    def _summarize(subset: list[CaseResult]) -> dict[str, int]:
        return {
            "positive_cases": len(subset),
            "unique_endpoints": len({c.operation for c in subset}),
        }

    violated = [c for c in cases if c.verdict == Verdict.VIOLATED]
    return {
        "O_ours": _summarize(violated),
        "O_ours_refusal_anchored": _summarize(
            [c for c in violated if c.evidence_tier == EvidenceTier.REFUSAL_ANCHORED]
        ),
        "O_ours_no_role_lattice": _summarize(
            [c for c in violated if c.violation_basis != ViolationBasis.ROLE_REFUSAL]
        ),
        "O_ours_no_subject_exposure": _summarize(
            [c for c in violated if c.violation_basis != ViolationBasis.SUBJECT_SCOPE]
        ),
        "O_private_default": _summarize(
            [c for c in cases if c.verdict in (Verdict.VIOLATED, Verdict.SUSPECTED)]
        ),
        "O_spec_only": _summarize(
            [c for c in violated if c.violation_basis == ViolationBasis.SPEC_AUTHENTICATION]
        ),
    }
