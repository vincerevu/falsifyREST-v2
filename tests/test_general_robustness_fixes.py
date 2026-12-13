"""Regression tests for the 6 general framework-agnostic robustness fixes."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver, collection_contains_item_id
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.identity import ActorIdentity, IdentityBinder
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec, match_trailing_slash
from falsifyrest.verdict.adjudicator import adjudicate_grid_evidence


def _write_spec(tmp_path: Path, paths: dict[str, Any]) -> OpenAPISpec:
    doc = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths}
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return OpenAPISpec(doc)


def test_http_client_isolates_cookies_per_actor_and_anonymous(tmp_path: Path, monkeypatch: Any) -> None:
    """Fix 1: Set-Cookie from an authenticated actor must never leak to anonymous or other actors."""
    monkeypatch.setenv("TEST_ADMIN_TOK", "tok-admin")
    monkeypatch.setenv("TEST_USER_TOK", "tok-user")

    seen_cookies: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        auth = request.headers.get("authorization", "")
        seen_cookies.append((auth, cookie))
        if request.url.path == "/api/me":
            if auth == "Bearer tok-admin":
                return httpx.Response(
                    200,
                    json={"id": "a1"},
                    headers={"Set-Cookie": "token=admin-session; Path=/"},
                )
            return httpx.Response(401, json={"detail": "unauthorized"})
        if request.url.path == "/api/admin/details":
            if auth == "Bearer tok-admin" or "token=admin-session" in cookie:
                return httpx.Response(200, json={"email": "admin@example.com"})
            return httpx.Response(401, json={"detail": "Not authenticated"})
        return httpx.Response(404)

    actors = [
        Actor(name="anonymous", role="ANONYMOUS", anonymous=True),
        Actor(name="admin", role="ADMIN", auth=AuthConfig(type="bearer", env="TEST_ADMIN_TOK")),
        Actor(name="user", role="USER", auth=AuthConfig(type="bearer", env="TEST_USER_TOK")),
    ]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(limit=50),
        transport=httpx.MockTransport(handler),
    )
    try:
        o_me = client.send(Probe("p1", "admin", "GET", "/api/me"))
        assert o_me.status_code == 200

        o_anon = client.send(Probe("p2", "anonymous", "GET", "/api/admin/details"))
        assert o_anon.status_code == 401

        o_user = client.send(Probe("p3", "user", "GET", "/api/admin/details"))
        assert o_user.status_code == 401
    finally:
        client.close()


def test_identity_binder_memoizes_failed_bootstrap_and_distinct_fallback(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Fix 2: Failed bootstrap must run only once, and distinct active credentials allow verified pairs."""
    monkeypatch.setenv("TOK_A", "secret-alpha")
    monkeypatch.setenv("TOK_B", "secret-beta")

    spec = _write_spec(
        tmp_path,
        {
            "/api/auth/me": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/items": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    )

    me_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal me_calls
        if request.url.path == "/api/auth/me":
            me_calls += 1
            return httpx.Response(404, json={"msg": "not found"})
        if request.url.path == "/api/items":
            return httpx.Response(200, json={"items": [{"id": "1"}]})
        return httpx.Response(404)

    actors = [
        Actor(name="owner", role="OWNER", auth=AuthConfig(type="bearer", env="TOK_A")),
        Actor(name="tester", role="VIEWER", auth=AuthConfig(type="bearer", env="TOK_B")),
    ]
    budget = RequestBudget(limit=200)
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=budget,
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        binder = IdentityBinder(client=client, openapi=spec)
        # First bootstrap scans candidates once and fails because /api/auth/me is 404 and /api/items is identical.
        assert binder.bootstrap() == {}
        first_me_calls = me_calls

        # Before both actors observe a valid 2xx response, fallback stays conservative (False).
        assert binder.is_verified_pair("owner", "tester") is False
        assert client.send(Probe("p_own", "owner", "GET", "/api/items")).is_2xx
        assert client.send(Probe("p_tst", "tester", "GET", "/api/items")).is_2xx
        used_after_probes = budget.used

        # Repeated verify/is_verified_pair calls must NEVER re-scan bootstrap.
        for _ in range(25):
            assert binder.verify("owner") is None
            assert binder.is_verified_pair("owner", "tester") is True
        assert me_calls == first_me_calls
        assert budget.used == used_after_probes

        # Same secret on both actors must still be rejected as unverified.
        monkeypatch.setenv("TOK_B", "secret-alpha")
        assert binder.is_verified_pair("owner", "tester") is False
    finally:
        client.close()


def test_trailing_slash_preserved_from_openapi_template(tmp_path: Path, monkeypatch: Any) -> None:
    """Fix 3: Trailing slashes from Django/DRF-style OpenAPI templates are preserved on item/delete paths."""
    assert match_trailing_slash("/api/v2/items/7", "/api/v2/items/{id}/") == "/api/v2/items/7/"
    assert match_trailing_slash("/api/v2/items/7/", "/api/v2/items/{id}") == "/api/v2/items/7"

    monkeypatch.setenv("TOK_OWN", "tok-own")
    spec = _write_spec(
        tmp_path,
        {
            "/api/v2/items/": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "created"}},
                },
            },
            "/api/v2/items/{id}/": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "delete": {"responses": {"204": {"description": "deleted"}}},
            },
        },
    )

    seen_paths: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append((request.method, request.url.path))
        if not request.url.path.endswith("/"):
            return httpx.Response(301, headers={"Location": request.url.path + "/"})
        if request.method == "POST" and request.url.path == "/api/v2/items/":
            return httpx.Response(201, json={"id": 42, "name": "created"})
        if request.method == "DELETE" and request.url.path == "/api/v2/items/42/":
            return httpx.Response(204)
        return httpx.Response(200, json={"id": 42, "name": "created"})

    actors = [Actor(name="owner", role="ADMIN", auth=AuthConfig(type="bearer", env="TOK_OWN"))]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(limit=50),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        fm = FixtureManager(client=client, openapi=spec)
        fx = fm.create_fixture(owner="owner", collection_path="/api/v2/items/")
        assert fx is not None
        assert fx.resource.item_path == "/api/v2/items/42/"
        assert fm.cleanup(fx) is True
        assert ("DELETE", "/api/v2/items/42/") in seen_paths
    finally:
        client.close()


def test_collection_mode_ignores_foreign_key_integer_collision() -> None:
    """Fix 5: Listing mode must match primary item IDs, not unrelated foreign keys like prod_type=2."""
    body = {"count": 1, "results": [{"id": 1, "name": "Inventory", "prod_type": 2}]}
    assert collection_contains_item_id(body, "1") is True
    assert collection_contains_item_id(body, "2") is False

    # Memos-style resource name suffix still matches cleanly.
    memos_body = {"memos": [{"name": "memos/42", "content": "hi"}]}
    assert collection_contains_item_id(memos_body, "42") is True
    assert collection_contains_item_id(memos_body, "99") is False

    observer = EffectObserver()
    obs = Observation(
        probe=Probe("p1", "editor", "GET", "/api/v2/products/"),
        status_code=200,
        body_json=body,
        body_text=json.dumps(body),
        content_type="application/json",
    )
    res2 = Resource(
        resource_id="2",
        owner="admin",
        operation_path="/api/v2/products/{id}/",
        item_path="/api/v2/products/2/",
        collection_path="/api/v2/products/",
    )
    eff_col = observer.observe_read(obs, expected_resource=res2, collection_mode=True)
    assert eff_col.has_effect is False


def test_admin_uuid_role_and_pagination_guards(tmp_path: Path, monkeypatch: Any) -> None:
    """Fix 4: UUID server_role must not mask ADMIN, and paginated listings must not trigger LISTING_EXCLUSION."""
    # 4a. Subject exposure: admin with UUID server_role reading viewer email is NOT flagged.
    actors = {
        "admin": Actor(name="admin", role="ADMIN"),
        "viewer": Actor(name="viewer", role="VIEWER"),
    }
    identities = {
        "admin": ActorIdentity(
            actor_name="admin",
            principal="u-admin",
            endpoint="GET /users/me",
            server_role="ad19665f-7f47-4588-9125-e9fe503322ce",
            unique_values=frozenset({"admin@example.com"}),
        ),
        "viewer": ActorIdentity(
            actor_name="viewer",
            principal="u-viewer",
            endpoint="GET /users/me",
            server_role="1c50dd3b-f4c2-5e3c-8ca7-9b35b20481f1",
            unique_values=frozenset({"viewer@example.com"}),
        ),
    }
    obs_list = [
        Observation(
            probe=Probe("p1", "admin", "GET", "/users"),
            status_code=200,
            body_json={"data": [{"id": "u-viewer", "email": "viewer@example.com"}]},
            body_text='{"data":[{"id":"u-viewer","email":"viewer@example.com"}]}',
            content_type="application/json",
            operation_key="GET /users",
        ),
        Observation(
            probe=Probe("p2", "admin", "GET", "/users"),
            status_code=200,
            body_json={"data": [{"id": "u-viewer", "email": "viewer@example.com"}]},
            body_text='{"data":[{"id":"u-viewer","email":"viewer@example.com"}]}',
            content_type="application/json",
            operation_key="GET /users",
        ),
    ]
    events = analyze_subject_exposure(
        observations=obs_list,
        actors=actors,
        identity_values={k: v.unique_values for k, v in identities.items()},
        server_roles={k: v.server_role or "" for k, v in identities.items()},
    )
    assert events == []

    # 4b. Paginated listing omission (100 items on page 1) must NOT emit LISTING_EXCLUSION,
    #     and same-instance ADMIN reading editor's calendar is NOT VIOLATED.
    monkeypatch.setenv("TOK_ADM", "tok-adm")
    monkeypatch.setenv("TOK_ED", "tok-ed")
    spec = _write_spec(
        tmp_path,
        {
            "/me": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/activity": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/activity/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    )

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/me":
            if auth == "Bearer tok-adm":
                return httpx.Response(200, json={"id": "a1", "role": "ad19665f-uuid"})
            if auth == "Bearer tok-ed":
                return httpx.Response(200, json={"id": "e1", "role": "1c50dd3b-uuid"})
            return httpx.Response(401)
        if request.url.path == "/activity":
            if auth == "Bearer tok-adm":
                # Full page of 100 items (IDs 1..100); item 102 is on page 2.
                return httpx.Response(200, json={"data": [{"id": i} for i in range(1, 101)]})
            if auth == "Bearer tok-ed":
                return httpx.Response(200, json={"data": [{"id": 102}]})
            return httpx.Response(403)
        if request.url.path == "/activity/102":
            if auth in ("Bearer tok-adm", "Bearer tok-ed"):
                return httpx.Response(200, json={"id": 102, "user": "e1"})
            return httpx.Response(403)
        return httpx.Response(404)

    actor_list = [
        Actor(name="anonymous", role="ANONYMOUS", anonymous=True),
        Actor(name="admin", role="ADMIN", auth=AuthConfig(type="bearer", env="TOK_ADM")),
        Actor(name="editor", role="EDITOR", auth=AuthConfig(type="bearer", env="TOK_ED")),
    ]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actor_list,
        budget=RequestBudget(limit=100),
        deadline=Deadline(),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        identity = IdentityBinder(client=client, openapi=spec)
        identity.bootstrap()
        observer = EffectObserver()
        queries = QueryCarrier()
        fixtures = FixtureManager(client=client, openapi=spec, queries=queries)
        runner = ExperimentRunner(
            client=client,
            observer=observer,
            identity=identity,
            fixtures=fixtures,
            queries=queries,
        )
        executor = CellExecutor(
            client=client,
            openapi=spec,
            runner=runner,
            fixtures=fixtures,
            identity=identity,
        )
        res = Resource(
            resource_id="102",
            owner="editor",
            operation_path="/activity/{id}",
            item_path="/activity/102",
            collection_path="/activity",
        )
        list_cell = Cell(ActorSlot.TESTER, Channel.LISTING.value, StateChange.DEFAULT, Action.READ)
        m = executor.execute(list_cell, resource=res, actor_name="admin")
        assert m.outcome == CellOutcome.UNAVAILABLE
        assert m.detail == "LISTING_OMITTED_PAGINATED"
        assert m.anchor is None

        resolver = GridResolver(
            executor=executor,
            actors={a.name: a for a in actor_list},
        )
        ev_list = resolver.resolve_case(resource=res, tester_name="admin", action=Action.READ)
        verdicts = [adjudicate_grid_evidence(ev).verdict.value for ev in ev_list]
        assert "VIOLATED" not in verdicts
    finally:
        client.close()


def test_role_concept_split_filters_self_scoped_static_children_but_keeps_real_leaks() -> None:
    """Fix 6: Self-scoped static child routes (/users/groups, /users/permissions) are filtered,
    while victim-parameterized (/admin/users/{id}/calendar-heatmap) and shared-record leaks survive."""
    actors = {
        "admin": Actor(name="admin", role="ADMIN"),
        "editor": Actor(name="editor", role="USER"),
        "viewer": Actor(name="viewer", role="USER"),
    }

    def obs(actor: str, path: str, op_key: str, status: int, body: Any) -> Observation:
        return Observation(
            probe=Probe(f"p:{actor}:{path}", actor, "GET", path),
            status_code=status,
            body_json=body,
            body_text=json.dumps(body),
            content_type="application/json",
            operation_key=op_key,
        )

    observations = [
        # Parent /api/v1/users/ -> admin 200, editor/viewer 401 x2
        obs("admin", "/api/v1/users/", "GET /api/v1/users/", 200, {"users": [{"id": "u1"}, {"id": "u2"}]}),
        obs("editor", "/api/v1/users/", "GET /api/v1/users/", 401, {"detail": "denied"}),
        obs("editor", "/api/v1/users/", "GET /api/v1/users/", 401, {"detail": "denied"}),
        obs("viewer", "/api/v1/users/", "GET /api/v1/users/", 401, {"detail": "denied"}),
        obs("viewer", "/api/v1/users/", "GET /api/v1/users/", 401, {"detail": "denied"}),
        # Self-scoped config dict /api/v1/users/permissions -> NOT a record leak
        obs("admin", "/api/v1/users/permissions", "GET /api/v1/users/permissions", 200, {"workspace": {"models": True}}),
        obs("editor", "/api/v1/users/permissions", "GET /api/v1/users/permissions", 200, {"workspace": {"models": False}}),
        # Self-scoped disjoint list /api/v1/users/groups -> admin [], editor [g-ed], viewer [g-vw]
        obs("admin", "/api/v1/users/groups", "GET /api/v1/users/groups", 200, []),
        obs("editor", "/api/v1/users/groups", "GET /api/v1/users/groups", 200, [{"id": "g-ed", "name": "Editors"}]),
        obs("viewer", "/api/v1/users/groups", "GET /api/v1/users/groups", 200, [{"id": "g-vw", "name": "Viewers"}]),
        # Real static shared-record leak /api/v1/users/selectlist -> overlaps with admin!
        obs("admin", "/api/v1/users/selectlist", "GET /api/v1/users/selectlist", 200, {"items": [{"id": "u1"}, {"id": "u2"}]}),
        obs("editor", "/api/v1/users/selectlist", "GET /api/v1/users/selectlist", 200, {"items": [{"id": "u1"}, {"id": "u2"}]}),
        # Real victim-parameterized BFLA (like Immich CVE-2026-104867)
        obs("admin", "/admin/users", "GET /admin/users", 200, [{"id": "u1"}]),
        obs("editor", "/admin/users", "GET /admin/users", 403, {"detail": "forbidden"}),
        obs("editor", "/admin/users", "GET /admin/users", 403, {"detail": "forbidden"}),
        obs(
            "editor",
            "/admin/users/u1/calendar-heatmap",
            "GET /admin/users/{id}/calendar-heatmap",
            200,
            {"from": "2026-01-01", "series": [{"date": "2026-01-01", "count": 3}]},
        ),
    ]
    anomalies = analyze_role_lattice(observations=observations, actors=actors)
    flagged_ops = {a.operation for a in anomalies if a.kind == "ROLE_CONCEPT_SPLIT"}
    assert "GET /api/v1/users/permissions" not in flagged_ops
    assert "GET /api/v1/users/groups" not in flagged_ops
    assert "GET /api/v1/users/selectlist" in flagged_ops
    assert "GET /admin/users/{id}/calendar-heatmap" in flagged_ops
    assert os.environ.get("NONEXISTENT_SENTINEL_CHECK") is None


def test_level1_admin_role_words_and_rpc_update_delete(tmp_path: Path, monkeypatch: Any) -> None:
    """Level 1: EDITOR is not treated as ADMIN in privilege-direction guard, and RPC POST /update + DELETE /delete work."""
    from falsifyrest.grid.resolver_support import is_admin_actor

    assert is_admin_actor(Actor(name="admin", role="ADMIN")) is True
    assert is_admin_actor(Actor(name="editor", role="EDITOR")) is False
    assert is_admin_actor(Actor(name="viewer", role="VIEWER")) is False

    monkeypatch.setenv("TOK_RPC_OWN", "rpc-own")
    spec = _write_spec(
        tmp_path,
        {
            "/api/v1/events/create": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["title"],
                                    "properties": {"title": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "created"}},
                }
            },
            "/api/v1/events/{event_id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/v1/events/{event_id}/update": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"title": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/v1/events/{event_id}/delete": {"delete": {"responses": {"200": {"description": "ok"}}}},
        },
    )

    state: dict[str, dict[str, Any]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/v1/events/create":
            payload = json.loads(request.content.decode())
            state["ev-1"] = {"id": "ev-1", "title": payload.get("title", "")}
            return httpx.Response(201, json=state["ev-1"])
        if request.method == "GET" and request.url.path == "/api/v1/events/ev-1":
            if "ev-1" in state:
                return httpx.Response(200, json=state["ev-1"])
            return httpx.Response(404)
        if request.method == "POST" and request.url.path == "/api/v1/events/ev-1/update":
            payload = json.loads(request.content.decode())
            state["ev-1"]["title"] = payload.get("title", state["ev-1"]["title"])
            return httpx.Response(200, json=state["ev-1"])
        if request.method == "DELETE" and request.url.path == "/api/v1/events/ev-1/delete":
            state.pop("ev-1", None)
            return httpx.Response(200, json={"deleted": True})
        return httpx.Response(404)

    actors = [Actor(name="owner", role="EDITOR", auth=AuthConfig(type="bearer", env="TOK_RPC_OWN"))]
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(limit=50),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        fm = FixtureManager(client=client, openapi=spec)
        fx = fm.create_fixture(owner="owner", collection_path="/api/v1/events")
        assert fx is not None
        assert fx.resource.item_path == "/api/v1/events/ev-1"
        assert fm.has_delete_operation(fx.resource.item_path) is True
        mut = fm.mutate_fixture(fx, actor="owner", changes={"title": "updated-title"})
        assert mut is not None and mut.is_2xx
        assert state["ev-1"]["title"] == "updated-title"
        assert fm.cleanup(fx) is True
        assert "ev-1" not in state
    finally:
        client.close()


def test_level1_cross_parent_swap_and_query_fk_read(tmp_path: Path, monkeypatch: Any) -> None:
    """Level 1 Pass 4: Refusal-anchored 2-ID cross-parent swap and query-param FK read detect BOLA cleanly."""
    from falsifyrest.grounding.seed_pool import SeedPool
    from falsifyrest.priors.naming import NamePriors
    from falsifyrest.stages.cross_parent import stage_cross_parent_and_fk_read
    from falsifyrest.substrate.models import CaseResult

    monkeypatch.setenv("TOK_ADM2", "tok-adm2")
    monkeypatch.setenv("TOK_ED2", "tok-ed2")
    spec = _write_spec(
        tmp_path,
        {
            "/api/me": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/channels/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/channels/{id}/messages/{msg_id}/thread": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/tables/{table_id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/comments": {
                "get": {
                    "parameters": [
                        {"name": "fk_model_id", "in": "query", "schema": {"type": "string"}},
                        {"name": "row_id", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            },
        },
    )

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        is_adm = auth == "Bearer tok-adm2"
        p = request.url.path
        if p == "/api/me":
            return httpx.Response(200, json={"id": "u-adm" if is_adm else "u-ed"})
        if p == "/api/channels/ch-priv":
            return httpx.Response(200, json={"id": "ch-priv"}) if is_adm else httpx.Response(403)
        if p == "/api/channels/ch-pub":
            return httpx.Response(200, json={"id": "ch-pub"})
        if p == "/api/channels/ch-priv/messages/msg-secret/thread":
            if is_adm:
                return httpx.Response(200, json=[{"id": "msg-secret", "content": "PRIVATE_THREAD_PAYLOAD_991"}])
            return httpx.Response(403)
        if p == "/api/channels/ch-pub/messages/msg-secret/thread":
            # Buggy handler checks channel membership on ch-pub, then fetches msg-secret without checking channel_id!
            return httpx.Response(200, json=[{"id": "msg-secret", "content": "PRIVATE_THREAD_PAYLOAD_991"}])
        if p == "/api/tables/tbl-vault":
            return httpx.Response(200, json={"id": "tbl-vault"}) if is_adm else httpx.Response(403)
        if p == "/api/comments":
            if request.url.params.get("fk_model_id") == "tbl-vault":
                return httpx.Response(200, json={"list": [{"id": "c1", "comment": "SECRET_BASE_COMMENT_771"}]})
            return httpx.Response(200, json={"list": []})
        return httpx.Response(404)

    actors = [
        Actor(name="admin", role="ADMIN", auth=AuthConfig(type="bearer", env="TOK_ADM2")),
        Actor(name="editor", role="EDITOR", auth=AuthConfig(type="bearer", env="TOK_ED2")),
    ]
    budget = RequestBudget(limit=100)
    deadline = Deadline()
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=budget,
        deadline=deadline,
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    try:
        identity = IdentityBinder(client=client, openapi=spec)
        identity.bootstrap()
        observer = EffectObserver()
        queries = QueryCarrier()
        fixtures = FixtureManager(client=client, openapi=spec, queries=queries)
        runner = ExperimentRunner(
            client=client, observer=observer, identity=identity, fixtures=fixtures, queries=queries
        )
        executor = CellExecutor(
            client=client, openapi=spec, runner=runner, fixtures=fixtures, identity=identity
        )
        pool = SeedPool()
        pool.add(
            Resource(
                resource_id="ch-priv",
                owner="admin",
                operation_path="/api/channels/{id}",
                item_path="/api/channels/ch-priv",
                collection_path="/api/channels",
            )
        )
        pool.add(
            Resource(
                resource_id="ch-pub",
                owner="editor",
                operation_path="/api/channels/{id}",
                item_path="/api/channels/ch-pub",
                collection_path="/api/channels",
            )
        )
        pool.add(
            Resource(
                resource_id="msg-secret",
                owner="admin",
                operation_path="/api/channels/{id}/messages/{msg_id}",
                item_path="/api/channels/ch-priv/messages/msg-secret",
                collection_path="/api/channels/ch-priv/messages",
                parent_id="ch-priv",
                parent_path="/api/channels/ch-priv",
            )
        )
        pool.add(
            Resource(
                resource_id="tbl-vault",
                owner="admin",
                operation_path="/api/tables/{table_id}",
                item_path="/api/tables/tbl-vault",
                collection_path="/api/tables",
            )
        )
        cases: list[CaseResult] = []
        stage_cross_parent_and_fk_read(
            client=client,
            openapi=spec,
            budget=budget,
            deadline=deadline,
            pool=pool,
            executor=executor,
            priors=NamePriors(enabled=True),
            cases=cases,
        )
        ops = {c.operation for c in cases if c.verdict.value == "VIOLATED"}
        assert "GET /api/channels/{id}/messages/{msg_id}/thread" in ops
        assert "GET /api/comments" in ops
    finally:
        client.close()


def test_sub_resource_refusal_does_not_trigger_parent_cross_channel_leak(tmp_path: Path, monkeypatch: Any) -> None:
    """Refusal on a static-suffix sub-endpoint (e.g. /{id}/history/) must not flag readable parent GETs."""
    from falsifyrest.engine.experiment import ExperimentRunner
    from falsifyrest.grid.axes import Action
    from falsifyrest.grid.primitives import CellExecutor
    from falsifyrest.grid.resolver import GridResolver
    from falsifyrest.grounding.identity import IdentityBinder
    from falsifyrest.priors.naming import NamePriors

    monkeypatch.setenv("TOK_ADM", "tok-adm")
    monkeypatch.setenv("TOK_USR", "tok-usr")
    spec = _write_spec(
        tmp_path,
        {
            "/api/docs/": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/docs/{id}/": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/docs/{id}/history/": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    )

    def handler(request: httpx.Request) -> httpx.Response:
        tok = request.headers.get("authorization", "")
        if request.url.path == "/api/docs/7/history/":
            if "tok-adm" in tok:
                return httpx.Response(200, json=[{"action": "created"}])
            return httpx.Response(403, json={"detail": "admin only"})
        if request.url.path == "/api/docs/7/":
            return httpx.Response(200, json={"id": 7, "title": "shared"})
        if request.url.path == "/api/docs/":
            return httpx.Response(200, json={"results": [{"id": 7, "title": "shared"}]})
        return httpx.Response(404)

    actors = [
        Actor(name="admin", role="ADMIN", auth=AuthConfig(type="bearer", env="TOK_ADM")),
        Actor(name="user", role="USER", auth=AuthConfig(type="bearer", env="TOK_USR")),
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
        obs = EffectObserver()
        ident = IdentityBinder(client=client, openapi=spec, priors=priors)
        fm = FixtureManager(client=client, openapi=spec)
        runner = ExperimentRunner(client=client, identity=ident, fixtures=fm, observer=obs)
        executor = CellExecutor(
            client=client,
            openapi=spec,
            runner=runner,
            fixtures=fm,
            identity=ident,
            priors=priors,
            observer=obs,
        )
        resolver = GridResolver(executor=executor, actors=client.actors)
        sub_res = Resource(
            resource_id="7",
            owner="admin",
            operation_path="/api/docs/{id}/history/",
            item_path="/api/docs/7/history/",
            collection_path="/api/docs/",
            body={"id": 7, "title": "shared"},
        )
        evidences = resolver.resolve_case(resource=sub_res, tester_name="user", action=Action.READ)
        assert len(evidences) == 1
        assert evidences[0].operation == "GET /api/docs/{id}/history/"
    finally:
        client.close()


def test_generate_multipart_omits_optional_fields_by_default() -> None:
    """generate_multipart(required_only=True) sends binary + required fields only, omitting optional FKs."""
    from falsifyrest.substrate.openapi import generate_multipart

    schema = {
        "type": "object",
        "required": ["document"],
        "properties": {
            "document": {"type": "string", "format": "binary"},
            "title": {"type": "string"},
            "correspondent": {"type": "integer", "nullable": True},
            "storage_path": {"type": "integer", "nullable": True},
        },
    }
    data, files = generate_multipart(schema, seed="probe")
    assert "document" in files
    assert data == {}

    data_all, files_all = generate_multipart(schema, seed="probe", required_only=False)
    assert "document" in files_all
    assert "correspondent" in data_all and "title" in data_all


def test_mutation_grid_respects_mutation_request_cap(tmp_path: Path, monkeypatch: Any) -> None:
    """stage_mutation_grid stops cleanly when budget.used reaches mutation_request_cap."""
    from falsifyrest.config import RunConfig, TargetConfig
    from falsifyrest.engine.experiment import ExperimentRunner
    from falsifyrest.grid.primitives import CellExecutor
    from falsifyrest.grid.resolver import GridResolver
    from falsifyrest.grounding.identity import IdentityBinder
    from falsifyrest.grounding.seed_pool import SeedPool
    from falsifyrest.priors.naming import NamePriors
    from falsifyrest.stages.mutation_grid import stage_mutation_grid
    from falsifyrest.substrate.budget import Deadline
    from falsifyrest.substrate.models import CaseResult

    monkeypatch.setenv("TOK_A", "tok-a")
    monkeypatch.setenv("TOK_B", "tok-b")
    spec = _write_spec(
        tmp_path,
        {
            "/api/items": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "post": {"responses": {"201": {"description": "ok"}}},
            },
            "/api/items/{id}": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "delete": {"responses": {"204": {"description": "ok"}}},
            },
        },
    )
    actors = [
        Actor(name="owner", role="USER", auth=AuthConfig(type="bearer", env="TOK_A")),
        Actor(name="other", role="USER", auth=AuthConfig(type="bearer", env="TOK_B")),
    ]
    budget = RequestBudget(limit=100)
    budget.consume(80, stage="grid_read")
    client = HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=budget,
        openapi=spec,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"id": 1})),
    )
    try:
        priors = NamePriors(enabled=True)
        obs = EffectObserver()
        ident = IdentityBinder(client=client, openapi=spec, priors=priors)
        fm = FixtureManager(client=client, openapi=spec)
        runner = ExperimentRunner(client=client, identity=ident, fixtures=fm, observer=obs)
        executor = CellExecutor(
            client=client,
            openapi=spec,
            runner=runner,
            fixtures=fm,
            identity=ident,
            priors=priors,
            observer=obs,
            disposable=True,
        )
        resolver = GridResolver(executor=executor, actors=client.actors)
        cfg = RunConfig(
            target=TargetConfig(base_url="http://test.local", openapi=tmp_path / "openapi.json", disposable=True),
            output_dir=tmp_path / "out",
            actors=tuple(actors),
        )
        cases: list[CaseResult] = []
        stage_mutation_grid(
            config=cfg,
            balanced_resources=[
                Resource(
                    resource_id="1",
                    owner="owner",
                    operation_path="/api/items/{id}",
                    item_path="/api/items/1",
                    collection_path="/api/items",
                    body={"id": 1, "name": "a"},
                )
            ],
            client=client,
            openapi=spec,
            budget=budget,
            deadline=Deadline(timeout_seconds=60.0),
            pool=SeedPool(),
            identity=ident,
            priors=priors,
            executor=executor,
            resolver=resolver,
            declared_channels=[],
            lifecycle_pairs={},
            cases=cases,
            mutation_request_cap=78,
        )
        assert cases == []
        assert budget.used == 80
    finally:
        client.close()
