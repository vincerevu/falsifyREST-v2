"""Unit tests for HTTPClient (MockTransport), config.load_config, and priors."""
from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from falsifyrest.config import load_config
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.substrate.budget import BudgetExhaustedError, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Actor, AuthConfig, Probe
from falsifyrest.substrate.openapi import OpenAPISpec

MINI_SPEC = OpenAPISpec(
    {
        "openapi": "3.0.3",
        "paths": {
            "/api/users/me": {"get": {"responses": {"200": {}}}, "delete": {"responses": {"204": {}}}},
            "/api/auth/logout": {"post": {"responses": {"204": {}}}},
            "/api/docs/{id}": {"get": {"responses": {"200": {}}}},
        },
    }
)


def _mock_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/api/users/me":
        auth = request.headers.get("authorization", "")
        if auth == "Bearer tok-alice-123":
            return httpx.Response(200, json={"id": "u1", "name": "alice"})
        return httpx.Response(401, json={"error": "unauthenticated"})
    if request.url.path == "/api/docs/42":
        return httpx.Response(
            200,
            json={
                "id": "42",
                "seen_header": request.headers.get("x-custom-key"),
                "seen_cookie": request.headers.get("cookie"),
                "seen_query": request.url.params.get("api_key"),
            },
        )
    return httpx.Response(404, json={"error": "not found"})


def test_http_client_auth_types_ledger_and_safety_gate() -> None:
    actors = [
        Actor(name="alice", role="member", auth=AuthConfig(type="bearer", static_value="tok-alice-123")),
        Actor(name="hdr", role="member", auth=AuthConfig(type="header", header="X-Custom-Key", static_value="k1")),
        Actor(name="ck", role="member", auth=AuthConfig(type="cookie", cookie="sid", static_value="c1")),
        Actor(name="qry", role="member", auth=AuthConfig(type="query", query="api_key", static_value="q1")),
    ]
    budget = RequestBudget(limit=10)
    with HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=budget,
        openapi=MINI_SPEC,
        is_protected=lambda m, p: is_protected_operation(m, p, explicit_protected=("POST /api/auth/logout",)),
        transport=httpx.MockTransport(_mock_handler),
    ) as client:
        # GET /api/users/me is allowed
        obs_me = client.send(Probe("p1", "alice", "GET", "/api/users/me"))
        assert obs_me.status_code == 200
        assert obs_me.body_json == {"id": "u1", "name": "alice"}
        assert obs_me.operation_key == "GET /api/users/me"

        # Anonymous sends no Authorization header
        obs_anon = client.send(Probe("p2", "anonymous", "GET", "/api/users/me"))
        assert obs_anon.status_code == 401

        # Header, cookie, query auth injection
        assert client.send(Probe("p3", "hdr", "GET", "/api/docs/42")).body_json["seen_header"] == "k1"
        assert "sid=c1" in (client.send(Probe("p4", "ck", "GET", "/api/docs/42")).body_json["seen_cookie"] or "")
        assert client.send(Probe("p5", "qry", "GET", "/api/docs/42")).body_json["seen_query"] == "q1"

        used_before = budget.used
        # Protected operations are blocked BEFORE consuming budget
        with pytest.raises(ProtectedOperationError):
            client.send(Probe("p6", "alice", "POST", "/api/auth/logout"))
        with pytest.raises(ProtectedOperationError):
            client.send(Probe("p7", "alice", "DELETE", "/api/users/me"))
        assert budget.used == used_before
        assert len(client.ledger) == 5


def test_http_client_stops_when_budget_exhausted() -> None:
    budget = RequestBudget(limit=1)
    with HTTPClient(
        base_url="http://test.local",
        actors=[Actor(name="alice", auth=AuthConfig(type="bearer", static_value="tok-alice-123"))],
        budget=budget,
        transport=httpx.MockTransport(_mock_handler),
    ) as client:
        client.send(Probe("p1", "alice", "GET", "/api/users/me"))
        with pytest.raises(BudgetExhaustedError):
            client.send(Probe("p2", "alice", "GET", "/api/users/me"))


def test_load_example_config_and_collect_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FALSIFYREST_ALICE_TOKEN", "alice-secret-value-99")
    monkeypatch.setenv("FALSIFYREST_LLM_API_KEY", "llm-secret-key-88")
    example = Path(__file__).resolve().parents[1] / "configs" / "example.yaml"
    cfg = load_config(example)
    assert cfg.target.base_url == "http://127.0.0.1:8888"
    assert cfg.target.disposable is True
    assert len(cfg.actors) == 3
    assert cfg.budget.max_requests == 20000
    assert "POST /api/auth/logout" in cfg.safety.protected_operations
    secrets = cfg.collect_secrets()
    assert "alice-secret-value-99" in secrets
    assert "llm-secret-key-88" in secrets


def test_name_priors_ablation_switch() -> None:
    on = NamePriors(enabled=True)
    off = NamePriors(enabled=False)

    assert on.is_self_identity_path("/api/v1/users/me")
    assert on.classify_access_enum_value("PRIVATE") == "RESTRICTED"
    assert on.classify_access_enum_value("PUBLIC") == "OPEN"
    assert on.is_membership_path("/api/orgs/{id}/members/{uid}")

    # Ablation off: every name-based prior returns False / None
    assert not off.is_self_identity_path("/api/v1/users/me")
    assert off.classify_access_enum_value("PRIVATE") is None
    assert not off.is_membership_path("/api/orgs/{id}/members/{uid}")


def test_load_config_rejects_unknown_keys(tmp_path) -> None:
    import pytest

    from falsifyrest.config import load_config

    spec = tmp_path / "spec.json"
    spec.write_text("{}", encoding="utf-8")
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        "target: {base_url: 'http://x', openapi: spec.json}\n"
        "actors: [{name: alice}]\n"
        "safety: {protected_ops: []}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="protected_ops"):
        load_config(cfg)


def test_method_sections_are_fixed_and_only_the_budget_is_overridable(tmp_path) -> None:
    import pytest

    from falsifyrest.config import load_config

    (tmp_path / "spec.json").write_text("{}", encoding="utf-8")
    base = "target: {base_url: 'http://x', openapi: spec.json}\nactors: [{name: alice}]\n"
    for section in ("grid: {max_cells_per_case: 4}", "budget: {max_requests: 5}", "priors: {enable_name_priors: false}",
                    "global_oracles: {role_lattice: false}"):
        cfg = tmp_path / "fixed.yaml"
        cfg.write_text(base + section + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="fixed in code"):
            load_config(cfg)
    cfg = tmp_path / "plain.yaml"
    cfg.write_text(base, encoding="utf-8")
    loaded = load_config(cfg, max_requests=50, timeout_seconds=9.0)
    assert (loaded.budget.max_requests, loaded.budget.timeout_seconds) == (50, 9.0)
    default = load_config(cfg)
    assert (default.budget.max_requests, default.budget.timeout_seconds) == (20000, 1800.0)
    assert default.grid.allow_non_refusal_owner_field and default.grid.enable_lifecycle_revoke
    assert default.llm.max_calls == 1


def test_load_config_records_state_reset_and_effective_settings(tmp_path) -> None:
    from falsifyrest.config import load_config

    spec = tmp_path / "spec.json"
    spec.write_text("{}", encoding="utf-8")
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        "target: {base_url: 'http://x', openapi: spec.json}\n"
        "actors: [{name: alice}]\n"
        "state_reset: {status: RESET, method: compose-down-up-seed}\n",
        encoding="utf-8",
    )
    loaded = load_config(cfg)
    assert loaded.state_reset == {"status": "RESET", "method": "compose-down-up-seed"}
    assert loaded.effective_settings()["grid"]["max_seeds_per_operation"] == 3
