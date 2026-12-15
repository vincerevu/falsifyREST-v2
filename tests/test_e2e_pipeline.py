"""End-to-end tests for Batch 6: full 5-stage pipeline on Mini-SynthLab, LLMProposer, labsetup, and CLI."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
from typer.testing import CliRunner

from falsifyrest.cli import app as cli_app
from falsifyrest.config import (
    BudgetConfig,
    GlobalOraclesConfig,
    GridConfig,
    LLMConfig,
    PriorsConfig,
    RunConfig,
    SafetyConfig,
    TargetConfig,
)
from falsifyrest.grounding.labsetup import seed_baseline_environment
from falsifyrest.grounding.llm_proposer import LLMProposer
from falsifyrest.pipeline import run_scan
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, EvidenceTier, Verdict, ViolationBasis
from falsifyrest.substrate.openapi import OpenAPISpec
from tests.fixtures.mini_synthlab import MINI_SYNTHLAB_SPEC, MiniSynthLab


def _make_config(tmp_path: Path) -> RunConfig:
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(MINI_SYNTHLAB_SPEC), encoding="utf-8")
    actors = (
        Actor("alice", role="member", tenant="org-a", auth=AuthConfig(type="bearer", static_value=MiniSynthLab.TOKENS["alice"])),
        Actor("peer_a", role="member", tenant="org-a", auth=AuthConfig(type="bearer", static_value=MiniSynthLab.TOKENS["peer_a"])),
        Actor("admin_a", role="admin", tenant="org-a", auth=AuthConfig(type="bearer", static_value=MiniSynthLab.TOKENS["admin_a"])),
        Actor("bob", role="member", tenant="org-b", auth=AuthConfig(type="bearer", static_value=MiniSynthLab.TOKENS["bob"])),
    )
    return RunConfig(
        target=TargetConfig(base_url="http://synthlab.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "run-output",
        actors=actors,
        budget=BudgetConfig(max_requests=1000, timeout_seconds=120.0),
        grid=GridConfig(
            enable_write_delete=True,
            enable_state_axis=True,
            enable_lifecycle_revoke=True,
            max_cells_per_case=8,
        ),
        global_oracles=GlobalOraclesConfig(role_lattice=True, subject_exposure=True),
        priors=PriorsConfig(enable_name_priors=True),
        safety=SafetyConfig(protected_operations=("POST /api/auth/logout",)),
    )


def test_full_pipeline_e2e_on_mini_synthlab_7_bugs_and_0_fp_traps(tmp_path: Path) -> None:
    lab = MiniSynthLab()
    cfg = _make_config(tmp_path)

    summary = run_scan(cfg, transport=httpx.MockTransport(lab.handler))

    assert summary.stopped_early is None
    assert summary.seed_count >= 4

    # Verify all 4 sanitized artifacts exist and contain ZERO actor tokens!
    for key in ("findings", "results", "report", "manifest"):
        p = summary.output_paths[key]
        assert p.is_file()
        raw_text = p.read_text(encoding="utf-8")
        for tok in MiniSynthLab.TOKENS.values():
            assert tok not in raw_text, f"Secret leaked in {key}!"

    violated = [f for f in summary.findings if f.verdict == Verdict.VIOLATED]
    ops_and_bases = {(f.operation, f.violation_basis, f.evidence_tier) for f in violated}

    # --- 7 Real Vulnerabilities MUST all be caught as VIOLATED ---
    # V1: NoAuth on GET /api/metrics. The spec inherits its security requirement and every caller, anonymous or
    # not, gets the same record-free content, so without a name prior the evidence matches a public service page:
    # it is sent to review (SUSPECTED), never exonerated.
    suspected = {(c.operation, c.reason) for c in summary.cases if c.verdict == Verdict.SUSPECTED}
    assert ("GET /api/metrics", "ANONYMOUS_UNIFORM_NON_SUBJECT_CONTENT") in suspected
    # V2: BOLA Read on GET /api/docs/{id}
    assert ("GET /api/docs/{id}", ViolationBasis.BEHAVIORAL_SCOPE, EvidenceTier.REFUSAL_ANCHORED) in ops_and_bases
    # V3: BOLA Cross-Channel P2 leak via parent project /api/projects/proj-1
    assert any(
        f.violation_basis == ViolationBasis.BEHAVIORAL_SCOPE
        and any(a.source and a.source.value == "CROSS_CHANNEL_DENIAL" for a in f.anchors)
        for f in violated
    )
    # V4: BOLA Write on PATCH /api/docs/{id}
    assert ("PATCH /api/docs/{id}", ViolationBasis.BEHAVIORAL_SCOPE, EvidenceTier.REFUSAL_ANCHORED) in ops_and_bases
    # V5: BFLA Role Lattice Inversion on GET /api/admin/audit
    assert ("GET /api/admin/audit", ViolationBasis.ROLE_REFUSAL, EvidenceTier.REFUSAL_ANCHORED) in ops_and_bases
    # V6: Lifecycle Revoke C4 (REVOKED_ACCESS_PERSISTS)
    assert any(
        any(a.source and a.source.value == "REVOKED_ACCESS_PERSISTS" for a in f.anchors)
        for f in violated
    )
    # V7: Subject Exposure on GET /api/posts/recent (kept in NON_REFUSAL_SUBJECT_SCOPED tier!)
    assert (
        "GET /api/posts/recent",
        ViolationBasis.SUBJECT_SCOPE,
        EvidenceTier.NON_REFUSAL_SUBJECT_SCOPED,
    ) in ops_and_bases

    # --- 4 False-Positive Traps MUST produce ZERO VIOLATED findings ---
    flagged_ops = {f.operation for f in violated}
    assert "GET /api/public-docs/{id}" not in flagged_ops  # T1: Public resource trap
    assert "GET /api/team-notes/{id}" not in flagged_ops  # T2: Same-tenant shared trap
    assert "GET /api/me" not in flagged_ops  # T3: Self-identity route
    assert "GET /api/directory" not in flagged_ops  # T4: Selective disclosure trap (Admin only)

    # Protected DELETE must NOT be flagged VIOLATED
    assert "DELETE /api/docs/{id}" not in flagged_ops
    # Fresh experiment fixtures (write/delete/state/lifecycle) must all be cleaned up:
    # only the original doc-1 plus at most 1 acquisition seed per empty actor may remain.
    assert len(lab.docs) <= 4 and "doc-1" in lab.docs


def test_llm_proposer_validates_against_spec_and_uses_disk_cache(tmp_path: Path) -> None:
    calls = {"n": 0}

    def fake_llm_handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "channels": [
                                        {"name": "DECL_PROJ", "path_template": "/api/projects/{projectId}", "query": {}},
                                        {"name": "DECL_FAKE", "path_template": "/api/hallucinated/{id}", "query": {}},
                                    ]
                                }
                            )
                        }
                    }
                ]
            },
        )

    spec = OpenAPISpec(MINI_SYNTHLAB_SPEC)
    cfg = LLMConfig(
        enabled=True,
        model="mock-llm",
        base_url="http://llm.local/v1",
        cache_dir=tmp_path / "llm-cache",
    )
    proposer = LLMProposer(cfg, transport=httpx.MockTransport(fake_llm_handler))

    first = proposer.propose_from_structural_graph(spec).declared_channels
    assert len(first) == 1  # Hallucinated path dropped!
    assert first[0].name == "DECL_PROJ"
    assert calls["n"] == 1 and proposer.cache_hits == 0

    # A second proposer over the same cache answers from disk with 0 network calls!
    proposer = LLMProposer(cfg, transport=httpx.MockTransport(fake_llm_handler))
    second = proposer.propose_from_structural_graph(spec).declared_channels
    assert second == first
    assert calls["n"] == 1 and proposer.cache_hits == 1


def test_labsetup_seeds_baseline_per_actor() -> None:
    lab = MiniSynthLab()
    spec = OpenAPISpec(MINI_SYNTHLAB_SPEC)
    actors = [
        Actor("alice", auth=AuthConfig(type="bearer", static_value=MiniSynthLab.TOKENS["alice"])),
        Actor("bob", auth=AuthConfig(type="bearer", static_value=MiniSynthLab.TOKENS["bob"])),
    ]
    with HTTPClient(
        base_url="http://synthlab.local",
        actors=actors,
        budget=RequestBudget(50),
        openapi=spec,
        transport=httpx.MockTransport(lab.handler),
    ) as client:
        report = seed_baseline_environment(client=client, openapi=spec, per_actor_limit=1)
        assert report.created_count == 2
        assert set(report.created_by_actor) == {"alice", "bob"}


def test_cli_help_and_commands_registered() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["--help"])
    assert res.exit_code == 0
    assert "scan" in res.stdout
    assert "setup" in res.stdout
