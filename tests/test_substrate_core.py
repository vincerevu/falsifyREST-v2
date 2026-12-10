"""Unit tests for substrate.models, substrate.budget, and substrate.sanitizer."""
from __future__ import annotations

import time

import pytest

from falsifyrest.substrate.budget import (
    BudgetExhaustedError,
    Deadline,
    DeadlineExpiredError,
    RequestBudget,
)
from falsifyrest.substrate.models import (
    Anchor,
    AuthConfig,
    CaseResult,
    EvidenceTier,
    Observation,
    Probe,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
)
from falsifyrest.substrate.sanitizer import REDACTED, Sanitizer


def test_auth_config_resolves_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_ALICE_TOK", "super-secret-token-123")
    cfg = AuthConfig(type="bearer", env="TEST_ALICE_TOK")
    assert cfg.resolve_secret() == "super-secret-token-123"
    assert AuthConfig(type="none", env="TEST_ALICE_TOK").resolve_secret() is None


def test_observation_status_and_content_helpers() -> None:
    probe = Probe(probe_id="p1", actor="alice", method="GET", path="/api/docs/1")
    ok_json = Observation(
        probe=probe,
        status_code=200,
        body_text='{"id": 1}',
        body_json={"id": 1},
        content_type="application/json",
    )
    assert ok_json.is_2xx and ok_json.is_json and not ok_json.is_html and not ok_json.is_denied

    spa_html = Observation(
        probe=probe,
        status_code=200,
        body_text="<!DOCTYPE html><html><body>SPA</body></html>",
        body_json=None,
        content_type="text/html; charset=utf-8",
    )
    assert spa_html.is_2xx and spa_html.is_html and not spa_html.is_json

    forbidden = Observation(probe=probe, status_code=403)
    assert forbidden.is_refusal and forbidden.is_denied and not forbidden.is_not_found

    missing = Observation(probe=probe, status_code=404)
    assert missing.is_not_found and missing.is_denied and not missing.is_refusal


def test_request_budget_enforces_hard_limit() -> None:
    budget = RequestBudget(limit=3)
    assert budget.remaining == 3
    assert budget.can_afford(3)
    budget.consume(2)
    assert budget.used == 2 and budget.remaining == 1
    assert not budget.can_afford(2)
    with pytest.raises(BudgetExhaustedError):
        budget.consume(2)
    # Failed consume must not mutate used count
    assert budget.used == 2
    budget.consume(1)
    assert budget.remaining == 0


def test_deadline_enforcement_and_timeout_clamping() -> None:
    d_open = Deadline(timeout_seconds=None)
    assert not d_open.expired
    assert d_open.http_timeout(7.5) == 7.5

    d_short = Deadline(timeout_seconds=0.05, started_monotonic=time.monotonic() - 1.0)
    assert d_short.expired
    with pytest.raises(DeadlineExpiredError):
        d_short.check()
    with pytest.raises(DeadlineExpiredError):
        d_short.http_timeout()

    d_future = Deadline(timeout_seconds=3.0)
    assert 0.1 <= d_future.http_timeout(10.0) <= 3.0


def test_sanitizer_redacts_secrets_headers_jwts_and_dataclasses() -> None:
    raw_token = "tok_live_998877665544332211"
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig_1234567890abcdef"
    sanitizer = Sanitizer([raw_token])

    case = CaseResult(
        case_id="c1",
        operation="GET /api/docs/{id}",
        tester="bob",
        owner="alice",
        verdict=Verdict.VIOLATED,
        reason=f"leaked via Bearer {raw_token} and jwt {fake_jwt}",
        violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
        evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
        anchors=[
            Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation="GET /api/docs/{id}",
                actor="bob",
                statuses=(403, 403),
            )
        ],
        measurements={"headers": {"Authorization": f"Bearer {raw_token}", "Cookie": "sid=abc123456"}},
    )

    dumped = sanitizer.dumps(case)
    assert raw_token not in dumped
    assert fake_jwt not in dumped
    assert "sid=abc123456" not in dumped
    assert REDACTED in dumped
    assert '"verdict": "VIOLATED"' in dumped
