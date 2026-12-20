"""Tests for general fixes: partial /me identity bootstrap, subject exposure GET-only refusal, standalone POST probe."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages.zero_param import probe_zero_param_functions
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe
from falsifyrest.substrate.openapi import load_openapi


def _write_spec(tmp_path: Path, paths: dict[str, Any]) -> Any:
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths}),
        encoding="utf-8",
    )
    return load_openapi(spec_path)


def test_identity_bootstrap_tolerates_service_bot_401_and_verifies_other_tenants(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """One bot/service actor returning 401 on /profile must not discard identity verification for other actors."""
    for name, tok in [
        ("TOK_A1", "tok-a1"),
        ("TOK_BOT", "tok-bot"),
        ("TOK_B1", "tok-b1"),
    ]:
        monkeypatch.setenv(name, tok)

    spec = _write_spec(
        tmp_path,
        {
            "/api/v1/profile": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/v1/items": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    )

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        if request.url.path == "/api/v1/profile":
            if auth == "Bearer tok-a1":
                return httpx.Response(200, json={"id": 1, "email": "a1@example.test", "role": "admin"})
            if auth == "Bearer tok-b1":
                return httpx.Response(200, json={"id": 2, "email": "b1@example.test", "role": "admin"})
            return httpx.Response(401, json={"error": "bots cannot access profile"})
        return httpx.Response(200, json={"items": []})

    actors = [
        Actor(name="admin_a", role="ADMIN", tenant="A", auth=AuthConfig(type="bearer", env="TOK_A1")),
        Actor(name="bot_a", role="BOT", tenant="A", auth=AuthConfig(type="bearer", env="TOK_BOT")),
        Actor(name="admin_b", role="ADMIN", tenant="B", auth=AuthConfig(type="bearer", env="TOK_B1")),
    ]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(limit=100),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        binder = IdentityBinder(client=client, openapi=spec)
        identities = binder.bootstrap()
        assert set(identities.keys()) == {"admin_a", "admin_b"}
        assert binder.is_verified_pair("admin_a", "admin_b") is True
        # Bot actor is still allowed once observed with a distinct active 2xx credential.
        assert client.send(Probe("bot_2xx", "bot_a", "GET", "/api/v1/items")).is_2xx
        assert binder.is_verified_pair("admin_a", "bot_a") is True
    finally:
        client.close()


def test_identity_bootstrap_tolerates_alias_credentials_for_same_user(tmp_path: Path, monkeypatch: Any) -> None:
    """Two credentials (e.g. JWT + PAT) belonging to one user must not reject /me or poison other pairs."""
    for name, tok in [
        ("TOK_U1_JWT", "tok-u1-jwt"),
        ("TOK_U1_PAT", "tok-u1-pat"),
        ("TOK_U2", "tok-u2"),
    ]:
        monkeypatch.setenv(name, tok)

    spec = _write_spec(
        tmp_path,
        {"/v2/user": {"get": {"responses": {"200": {"description": "ok"}}}}},
    )

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        if auth in ("Bearer tok-u1-jwt", "Bearer tok-u1-pat"):
            return httpx.Response(200, json={"id": 10, "username": "u1@example.test"})
        if auth == "Bearer tok-u2":
            return httpx.Response(200, json={"id": 20, "username": "u2@example.test"})
        return httpx.Response(401)

    actors = [
        Actor(name="user_a", role="USER", tenant="A", auth=AuthConfig(type="bearer", env="TOK_U1_JWT")),
        Actor(name="user_a_pat", role="USER", tenant="A", auth=AuthConfig(type="bearer", env="TOK_U1_PAT")),
        Actor(name="user_b", role="USER", tenant="B", auth=AuthConfig(type="bearer", env="TOK_U2")),
    ]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(limit=100),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        binder = IdentityBinder(client=client, openapi=spec)
        identities = binder.bootstrap()
        assert set(identities.keys()) == {"user_a", "user_a_pat", "user_b"}
        assert binder.is_verified_pair("user_a", "user_a_pat") is False
        assert binder.is_verified_pair("user_a", "user_b") is True
    finally:
        client.close()


def test_subject_exposure_ignores_non_get_refusal_and_same_principal() -> None:
    """POST refusals on /api-keys must not forge a GET FIELD_CHANNEL_DENIAL, nor same-principal aliases leak self."""
    actors = {
        "admin_a": Actor(name="admin_a", role="ADMIN", tenant="A"),
        "user_a": Actor(name="user_a", role="USER", tenant="A"),
        "user_a_pat": Actor(name="user_a_pat", role="USER", tenant="A"),
    }
    obs = [
        # Pairwise-disjoint GET /v2/api-keys channel
        Observation(
            probe=Probe("p1", "user_a", "GET", "/v2/api-keys"),
            status_code=200,
            body_json={"items": [{"username": "user_a@example.test"}]},
            operation_key="GET /v2/api-keys",
        ),
        Observation(
            probe=Probe("p2", "admin_a", "GET", "/v2/api-keys"),
            status_code=200,
            body_json={"items": [{"username": "admin_a@example.test"}]},
            operation_key="GET /v2/api-keys",
        ),
        # Non-GET refusals on /v2/api-keys for admin_a (must NOT forge GET refusal anchor)
        Observation(
            probe=Probe("p3", "admin_a", "POST", "/v2/api-keys"),
            status_code=403,
            body_json={"error": "forbidden"},
            operation_key="POST /v2/api-keys",
        ),
        Observation(
            probe=Probe("p4", "admin_a", "POST", "/v2/api-keys"),
            status_code=403,
            body_json={"error": "forbidden"},
            operation_key="POST /v2/api-keys",
        ),
        # GET refusals on /v2/api-keys for user_a_pat (same principal as user_a!)
        Observation(
            probe=Probe("p5", "user_a_pat", "GET", "/v2/api-keys"),
            status_code=403,
            body_json={"error": "forbidden"},
            operation_key="GET /v2/api-keys",
        ),
        Observation(
            probe=Probe("p6", "user_a_pat", "GET", "/v2/api-keys"),
            status_code=403,
            body_json={"error": "forbidden"},
            operation_key="GET /v2/api-keys",
        ),
        # Exposure on project resource read by admin_a and user_a_pat
        Observation(
            probe=Probe("p7", "admin_a", "GET", "/v2/projects/7/jobs"),
            status_code=200,
            body_json={"author": "user_a@example.test"},
            operation_key="GET /v2/projects/{projectId}/jobs",
        ),
        Observation(
            probe=Probe("p8", "admin_a", "GET", "/v2/projects/7/jobs"),
            status_code=200,
            body_json={"author": "user_a@example.test"},
            operation_key="GET /v2/projects/{projectId}/jobs",
        ),
        Observation(
            probe=Probe("p9", "user_a_pat", "GET", "/v2/user"),
            status_code=200,
            body_json={"username": "user_a@example.test"},
            operation_key="GET /v2/user",
        ),
        Observation(
            probe=Probe("p10", "user_a_pat", "GET", "/v2/user"),
            status_code=200,
            body_json={"username": "user_a@example.test"},
            operation_key="GET /v2/user",
        ),
    ]
    events = analyze_subject_exposure(
        observations=obs,
        actors=actors,
        verified_principals={"admin_a": "1", "user_a": "6", "user_a_pat": "6"},
    )
    assert events == []


def test_zero_param_probes_standalone_post_action(tmp_path: Path, monkeypatch: Any) -> None:
    """Standalone parameter-free POST actions without a matching GET must still be probed across roles."""
    monkeypatch.setenv("TOK_ADM", "tok-adm")
    monkeypatch.setenv("TOK_LOW", "tok-low")
    spec = _write_spec(
        tmp_path,
        {
            "/api/actions/run": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "object", "properties": {"code": {"type": "string"}}}}},
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    )
    seen_actors: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/actions/run":
            seen_actors.append(request.headers.get("Authorization", ""))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    actors = [
        Actor(name="admin", role="ADMIN", auth=AuthConfig(type="bearer", env="TOK_ADM")),
        Actor(name="low", role="USER", auth=AuthConfig(type="bearer", env="TOK_LOW")),
    ]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(limit=100),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        priors = NamePriors(enabled=True)
        fixtures = FixtureManager(client=client, openapi=spec)
        probe_zero_param_functions(
            client=client,
            openapi=spec,
            identity=IdentityBinder(client=client, openapi=spec, priors=priors),
            observer=EffectObserver(),
            priors=priors,
            fixtures=fixtures,
            disposable=True,
        )
        assert "Bearer tok-adm" in seen_actors
        assert "Bearer tok-low" in seen_actors
    finally:
        client.close()
