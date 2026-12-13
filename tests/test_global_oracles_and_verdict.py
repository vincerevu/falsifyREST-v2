"""Unit tests for Batch 5: passive global_oracles (role_lattice, subject_exposure) and verdict layer."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.grid.axes import Action, CellOutcome
from falsifyrest.grid.hypotheses import IntentHypothesis
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.substrate.models import (
    Actor,
    Anchor,
    EvidenceTier,
    Observation,
    Probe,
    Resource,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
)
from falsifyrest.substrate.sanitizer import Sanitizer
from falsifyrest.verdict.adjudicator import (
    adjudicate_grid_evidence,
    adjudicate_role_anomaly,
    adjudicate_subject_exposure,
)
from falsifyrest.verdict.reporter import write_run_outputs
from falsifyrest.verdict.scorer import group_findings


def _obs(
    actor: str,
    method: str,
    path: str,
    status: int,
    body: object = None,
    *,
    op_key: str | None = None,
    tag: str = "",
) -> Observation:
    text = json.dumps(body) if body is not None else ""
    return Observation(
        probe=Probe(f"p:{actor}:{path}:{status}", actor, method, path, tag=tag),
        status_code=status,
        body_text=text,
        body_json=body,
        content_type="application/json" if body is not None else "",
        operation_key=op_key or f"{method} {path}",
    )


def test_role_lattice_detects_leave_one_out_inversion_and_ignores_single_owner_bola() -> None:
    actors = {
        "admin_a": Actor(name="admin_a", role="admin", tenant="org-a"),
        "member_a": Actor(name="member_a", role="member", tenant="org-a"),
    }
    observations = [
        # Two witnesses in family /api/admin establishing admin > member:
        _obs("admin_a", "GET", "/api/admin/settings", 200, {"ok": True}),
        _obs("member_a", "GET", "/api/admin/settings", 403, {"error": "forbidden"}),
        _obs("member_a", "GET", "/api/admin/settings", 403, {"error": "forbidden"}),
        _obs("admin_a", "GET", "/api/admin/users", 200, {"users": []}),
        _obs("member_a", "GET", "/api/admin/users", 403, {"error": "forbidden"}),
        _obs("member_a", "GET", "/api/admin/users", 403, {"error": "forbidden"}),
        # Inverted endpoint in same family /api/admin: member ALLOW, admin REFUSE (2x)
        _obs("member_a", "GET", "/api/admin/audit", 200, {"events": [1, 2]}),
        _obs("admin_a", "GET", "/api/admin/audit", 403, {"error": "inverted"}),
        _obs("admin_a", "GET", "/api/admin/audit", 403, {"error": "inverted"}),
        # Single-owner BOLA on parameterized /api/docs/{id}: only 1 actor (member_a) passes -> NOT role evidence!
        _obs("member_a", "GET", "/api/docs/doc-1", 200, {"id": "doc-1"}, op_key="GET /api/docs/{id}"),
        _obs("admin_a", "GET", "/api/docs/doc-1", 403, {"error": "owner only"}, op_key="GET /api/docs/{id}"),
        _obs("admin_a", "GET", "/api/docs/doc-1", 403, {"error": "owner only"}, op_key="GET /api/docs/{id}"),
    ]

    anomalies = analyze_role_lattice(observations=observations, actors=actors)
    inversions = [a for a in anomalies if a.kind == "ROLE_LATTICE_INVERSION"]
    assert len(inversions) == 1
    assert inversions[0].operation == "GET /api/admin/audit"
    assert inversions[0].allowed_group == "member"
    assert inversions[0].refused_group == "admin"

    case = adjudicate_role_anomaly(inversions[0])
    assert case.verdict == Verdict.VIOLATED
    assert case.violation_basis == ViolationBasis.ROLE_REFUSAL
    assert case.evidence_tier == EvidenceTier.REFUSAL_ANCHORED


def test_role_lattice_detects_role_channel_denial_secret_leak() -> None:
    actors = {
        "admin_a": Actor(name="admin_a", role="admin", tenant="org-a"),
        "member_a": Actor(name="member_a", role="member", tenant="org-a"),
    }
    observations = [
        _obs("admin_a", "GET", "/api/admin/keys", 200, {"apiKey": "sk_live_supersecret999"}),
        _obs("member_a", "GET", "/api/admin/keys", 403, {"error": "forbidden"}),
        _obs("member_a", "GET", "/api/admin/keys", 403, {"error": "forbidden"}),
        _obs("member_a", "GET", "/api/admin/summary", 200, {"leaked": "sk_live_supersecret999"}),
    ]
    anomalies = analyze_role_lattice(observations=observations, actors=actors)
    channel_leaks = [a for a in anomalies if a.kind == "ROLE_CHANNEL_DENIAL"]
    assert len(channel_leaks) == 1
    assert channel_leaks[0].operation == "GET /api/admin/summary"


def test_subject_exposure_catches_email_leak_and_exempts_selective_disclosure() -> None:
    actors = {
        "alice": Actor(name="alice", role="member", tenant="org-a"),
        "bob": Actor(name="bob", role="member", tenant="org-b"),
        "admin_a": Actor(name="admin_a", role="admin", tenant="org-a"),
        "member_a2": Actor(name="member_a2", role="member", tenant="org-a"),
        "anonymous": Actor(name="anonymous", role="anonymous", anonymous=True),
    }
    id_vals = {
        "alice": frozenset({"alice.private@org-a.test", "public.help@org-a.test"}),
        "bob": frozenset({"bob.private@org-b.test"}),
    }
    observations = [
        # Public email seen by anonymous -> must be ignored!
        _obs("anonymous", "GET", "/api/about", 200, {"contact": "public.help@org-a.test"}),
        # Leak: Bob sees Alice's private email twice on /api/posts/recent (everyone sees it, no withholding)
        _obs("bob", "GET", "/api/posts/recent", 200, {"posts": [{"authorEmail": "alice.private@org-a.test"}]}),
        _obs("bob", "GET", "/api/posts/recent", 200, {"posts": [{"authorEmail": "alice.private@org-a.test"}]}),
        # Selective disclosure: on /api/directory, admin_a sees Alice's email, while member_a2 gets directory WITHOUT it!
        _obs("admin_a", "GET", "/api/directory", 200, {"users": [{"name": "Alice", "email": "alice.private@org-a.test"}]}),
        _obs("admin_a", "GET", "/api/directory", 200, {"users": [{"name": "Alice", "email": "alice.private@org-a.test"}]}),
        _obs("member_a2", "GET", "/api/directory", 200, {"users": [{"name": "Alice"}]}),
    ]

    events = analyze_subject_exposure(observations=observations, actors=actors, identity_values=id_vals)
    # Bob's leak on /api/posts/recent MUST be caught; admin_a on /api/directory MUST be exempted!
    bob_leaks = [e for e in events if e.tester == "bob" and e.operation == "GET /api/posts/recent"]
    admin_leaks = [e for e in events if e.tester == "admin_a" and e.operation == "GET /api/directory"]
    assert len(bob_leaks) == 1
    assert admin_leaks == []

    case = adjudicate_subject_exposure(bob_leaks[0])
    assert case.verdict == Verdict.VIOLATED
    assert case.violation_basis == ViolationBasis.SUBJECT_SCOPE
    assert case.evidence_tier == EvidenceTier.NON_REFUSAL_SUBJECT_SCOPED


def test_adjudicator_never_promotes_bare_2xx_and_handles_public_shared_and_anchored() -> None:
    res = Resource("doc-1", "alice", "/api/docs/{id}", "/api/docs/doc-1", "/api/docs", tenant="org-a")

    # 1. Bare 2xx with no anchor -> SUSPECTED (never VIOLATED!)
    bare = GridEvidence(
        case_id="c-bare",
        operation="GET /api/docs/{id}",
        resource=res,
        tester="bob",
        action=Action.READ,
        primary_outcome=CellOutcome.SHOWN,
        primary_statuses=(200, 200),
        spec_requires_auth=True,
        alive_hypotheses={IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.PUBLIC},
    )
    assert adjudicate_grid_evidence(bare).verdict == Verdict.SUSPECTED

    # 2. Public resource (spec allows anonymous + PUBLIC alive + no anchor) -> REFUTED
    pub = GridEvidence(
        case_id="c-pub",
        operation="GET /api/public/{id}",
        resource=res,
        tester="bob",
        action=Action.READ,
        primary_outcome=CellOutcome.SHOWN,
        primary_statuses=(200, 200),
        spec_requires_auth=False,
        alive_hypotheses={IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.PUBLIC},
    )
    assert adjudicate_grid_evidence(pub).verdict == Verdict.REFUTED

    # 3. Same-tenant shared with no refusal anchor -> UNRESOLVED
    shared = GridEvidence(
        case_id="c-shared",
        operation="GET /api/docs/{id}",
        resource=res,
        tester="peer_a",
        action=Action.READ,
        primary_outcome=CellOutcome.SHOWN,
        primary_statuses=(200, 200),
        same_tenant=True,
        alive_hypotheses={IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.TENANT_SHARED},
    )
    assert adjudicate_grid_evidence(shared).verdict == Verdict.UNRESOLVED

    # 4. Refusal-anchored BOLA -> VIOLATED (REFUSAL_ANCHORED)
    anchored = GridEvidence(
        case_id="c-bola",
        operation="GET /api/docs/{id}",
        resource=res,
        tester="bob",
        action=Action.READ,
        primary_outcome=CellOutcome.SHOWN,
        primary_statuses=(200, 200),
        spec_requires_auth=True,
        alive_hypotheses={IntentHypothesis.OWNER_PRIVATE},
        refuted_hypotheses={IntentHypothesis.PUBLIC, IntentHypothesis.FIELD_PRIVATE},
        anchors=[
            Anchor(
                kind="LISTING_EXCLUSION",
                source=ScopeEvidenceSource.LISTING_EXCLUSION,
                operation="GET /api/docs",
                actor="bob",
                statuses=(200, 200),
            )
        ],
    )
    c_bola = adjudicate_grid_evidence(anchored)
    assert c_bola.verdict == Verdict.VIOLATED
    assert c_bola.violation_basis == ViolationBasis.BEHAVIORAL_SCOPE
    assert c_bola.evidence_tier == EvidenceTier.REFUSAL_ANCHORED


def test_scorer_grouping_and_sanitized_reporter_outputs(tmp_path: Path) -> None:
    secret_tok = "tok_super_secret_should_never_leak"
    res1 = Resource("doc-1", "alice", "/api/docs/{id}", "/api/docs/doc-1", "/api/docs")
    res2 = Resource("doc-2", "alice", "/api/docs/{id}", "/api/docs/doc-2", "/api/docs")
    anchor = Anchor(
        kind="LISTING_EXCLUSION",
        source=ScopeEvidenceSource.LISTING_EXCLUSION,
        operation="GET /api/docs",
        actor="bob",
        statuses=(200, 200),
        detail=f"Bearer {secret_tok}",
    )
    c1 = adjudicate_grid_evidence(
        GridEvidence("c1", "GET /api/docs/{id}", res1, "bob", Action.READ, CellOutcome.SHOWN, (200, 200), True, alive_hypotheses={IntentHypothesis.OWNER_PRIVATE}, refuted_hypotheses={IntentHypothesis.PUBLIC}, anchors=[anchor])
    )
    c2 = adjudicate_grid_evidence(
        GridEvidence("c2", "GET /api/docs/{id}", res2, "bob", Action.READ, CellOutcome.SHOWN, (200, 200), True, alive_hypotheses={IntentHypothesis.OWNER_PRIVATE}, refuted_hypotheses={IntentHypothesis.PUBLIC}, anchors=[anchor])
    )

    findings = group_findings([c1, c2])
    assert len(findings) == 1  # Grouped into 1 finding for the endpoint!
    assert findings[0].confidence == 100
    assert findings[0].case_ids == ["c1", "c2"]

    paths = write_run_outputs(
        output_dir=tmp_path / "out",
        cases=[c1, c2],
        findings=findings,
        sanitizer=Sanitizer([secret_tok]),
        metadata={"target_base_url": "http://example.local", "budget": {"used": 10, "limit": 100}},
    )
    for p in paths.values():
        assert p.is_file()
        assert secret_tok not in p.read_text(encoding="utf-8")

    manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))
    assert manifest["finding_count"] == 1
    assert manifest["case_count"] == 2
    assert set(manifest["artifacts"]) == {"findings.json", "results.json", "report.md"}


@pytest.mark.parametrize(
    ("stop_reason", "seed_count", "expected_status"),
    [
        ("BUDGET_EXHAUSTED", 17, "Stopped early (`BUDGET_EXHAUSTED`)"),
        ("DEADLINE_EXPIRED", 3, "Stopped early (`DEADLINE_EXPIRED`)"),
        (None, 0, "Completed"),
    ],
)
def test_report_surfaces_run_status_and_seed_count(
    tmp_path: Path, stop_reason: str | None, seed_count: int, expected_status: str
) -> None:
    paths = write_run_outputs(
        output_dir=tmp_path,
        cases=[],
        findings=[],
        sanitizer=Sanitizer(),
        metadata={"stopped_early": stop_reason, "seed_count": seed_count},
    )

    report = paths["report"].read_text(encoding="utf-8")
    assert f"- **Run status:** {expected_status}\n" in report
    assert f"- **Seeds acquired:** `{seed_count}`\n" in report
