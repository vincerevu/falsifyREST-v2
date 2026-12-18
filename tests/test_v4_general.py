"""Tests for the v4 general fixes: spec security as a prior, shared-record content, two-round tester scheduling."""
from __future__ import annotations

from falsifyrest.grid.axes import Action, CellOutcome
from falsifyrest.grid.hypotheses import IntentHypothesis, initial_hypotheses
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.stages.selection import split_tester_rounds
from falsifyrest.stages.zero_param import uniform_non_subject
from falsifyrest.substrate.models import Actor, Resource, Verdict, ViolationBasis
from falsifyrest.verdict.adjudicator import (
    StageProbeEvidence,
    adjudicate_grid_evidence,
    adjudicate_stage_probe,
)

RES = Resource("7", "alice", "/api/things/{id}", "/api/things/7", "/api/things")


def _anon(action: Action, alive: set[IntentHypothesis]) -> GridEvidence:
    return GridEvidence(
        case_id="c", operation="GET /api/things/{id}", resource=RES, tester="anonymous", action=action,
        primary_outcome=CellOutcome.SHOWN, primary_statuses=(200, 200), spec_requires_auth=True,
        tester_anonymous=True, alive_hypotheses=alive,
    )


def test_spec_security_does_not_prune_public_for_anonymous_reads_only() -> None:
    owner, anon = Actor("alice"), Actor("anonymous", anonymous=True)
    assert IntentHypothesis.PUBLIC in initial_hypotheses(owner, anon, spec_requires_auth=True, action=Action.READ)
    assert initial_hypotheses(owner, anon, spec_requires_auth=True, action=Action.WRITE) == {IntentHypothesis.OWNER_PRIVATE}


def test_anonymous_read_on_declared_auth_needs_public_refuted() -> None:
    alive = {IntentHypothesis.OWNER_PRIVATE, IntentHypothesis.PUBLIC}
    case = adjudicate_grid_evidence(_anon(Action.READ, alive))
    assert case.verdict == Verdict.SUSPECTED
    assert case.reason == "ANONYMOUS_READ_SPEC_AUTH_PUBLIC_NOT_REFUTED"
    refuted = adjudicate_grid_evidence(_anon(Action.READ, {IntentHypothesis.OWNER_PRIVATE}))
    assert refuted.verdict == Verdict.VIOLATED
    assert refuted.violation_basis == ViolationBasis.SPEC_AUTHENTICATION


def test_anonymous_write_on_declared_auth_stays_violated() -> None:
    case = adjudicate_grid_evidence(_anon(Action.WRITE, {IntentHypothesis.OWNER_PRIVATE}))
    assert case.verdict == Verdict.VIOLATED
    assert case.violation_basis == ViolationBasis.SPEC_AUTHENTICATION


def test_noauth_uniform_content_is_suspected_even_with_per_operation_security() -> None:
    base = dict(kind="NOAUTH", case_id="n", operation="GET /api/langs", tester="anonymous", reproduced=True,
                spec_requires_auth=True, explicit_security=True, statuses=(200, 200))
    uniform = adjudicate_stage_probe(StageProbeEvidence(**base, uniform_non_subject=True))
    assert uniform is not None and uniform.verdict == Verdict.SUSPECTED
    varied = adjudicate_stage_probe(StageProbeEvidence(**base, uniform_non_subject=False))
    assert varied is not None and varied.verdict == Verdict.VIOLATED


def test_record_lists_are_shared_only_when_every_id_is_proven_shared() -> None:
    rows = [{"id": 11, "name": "squat"}, {"id": 12, "name": "bench"}]
    assert uniform_non_subject([rows, rows], [rows], set()) is False
    assert uniform_non_subject([rows, rows], [rows], set(), {"11"}) is False
    assert uniform_non_subject([rows, rows], [rows], set(), {"11", "12"}) is True
    assert uniform_non_subject([rows, rows], [rows], {"squat"}, {"11", "12"}) is False


def test_seed_pool_shared_and_restricted_ids() -> None:
    pool = SeedPool()
    for actor in ("a", "b", "c"):
        pool.record_container_id("/api/langs", actor, "1")
    pool.record_container_id("/api/logs", "a", "9")
    pool.record_container_id("/api/logs", "b", "8")
    pool.record_container_id("/api/solo", "a", "5")
    assert pool.shared_ids() == {"1"}
    assert pool.restricted_ids() == {"9", "8", "5"}


def test_split_tester_rounds_takes_one_per_rank_and_tenant_relation() -> None:
    owner = Actor("o", role="USER", tenant="t1")
    peers = [Actor("p1", role="USER", tenant="t1"), Actor("p2", role="USER", tenant="t1"),
             Actor("x1", role="USER", tenant="t2"), Actor("x2", role="USER", tenant="t2"),
             Actor("g", role="GUEST", tenant="t1"), Actor("adm", role="ADMIN", tenant=None)]
    first, rest = split_tester_rounds(owner, peers)
    assert [a.name for a in first] == ["p1", "x1", "g", "adm"]
    assert [a.name for a in rest] == ["p2", "x2"]
    assert split_tester_rounds(None, []) == ([], [])
