"""Unit & integration tests for Batch 3: grounding (identity, seed_pool, acquisition) and engine."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.acquisition import acquire_live_seeds
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.trace import acquire_from_trace
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe
from falsifyrest.substrate.openapi import OpenAPISpec

MOCK_SPEC = OpenAPISpec(
    {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {"description": "self"}}}},
            "/api/projects": {
                "get": {"responses": {"200": {"description": "projects"}}},
            },
            "/api/projects/{projectId}": {
                "get": {"responses": {"200": {"description": "project"}}},
            },
            "/api/projects/{projectId}/tasks": {
                "get": {"responses": {"200": {"description": "tasks"}}},
            },
            "/api/projects/{projectId}/tasks/{taskId}": {
                "get": {"responses": {"200": {"description": "task"}}},
            },
            "/api/docs": {
                "get": {"responses": {"200": {"description": "docs"}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["title"],
                                    "properties": {
                                        "title": {"type": "string"},
                                        "visibility": {"type": "string", "enum": ["private", "public"]},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "created"}},
                },
            },
            "/api/docs/{id}": {
                "get": {"responses": {"200": {"description": "doc"}}},
                "patch": {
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
                    "responses": {"200": {"description": "updated"}},
                },
                "delete": {"responses": {"204": {"description": "deleted"}}},
            },
        },
    }
)


class _StatefulMockAPI:
    """In-memory multi-tenant REST API for testing grounding & engine cleanly."""

    def __init__(self, *, vuln_read: bool = True, vuln_write: bool = True, vuln_delete: bool = False) -> None:
        self.vuln_read = vuln_read
        self.vuln_write = vuln_write
        self.vuln_delete = vuln_delete
        self.users = {
            "tok-alice": {"id": "u-alice", "email": "alice@org-a.test", "role": "member", "tenant": "org-a"},
            "tok-bob": {"id": "u-bob", "email": "bob@org-b.test", "role": "member", "tenant": "org-b"},
        }
        self.projects = {"proj-1": {"id": "proj-1", "owner": "u-alice", "name": "Alpha"}}
        self.tasks = {"task-9": {"id": "task-9", "projectId": "proj-1", "owner": "u-alice", "title": "SecretTask"}}
        self.docs: dict[str, dict[str, Any]] = {
            "doc-1": {"id": "doc-1", "owner": "u-alice", "title": "Alice Private Doc", "visibility": "private"}
        }
        self._seq = 100

    def _caller(self, request: httpx.Request) -> dict[str, Any] | None:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return self.users.get(auth.split(" ", 1)[1])
        return None

    def handler(self, request: httpx.Request) -> httpx.Response:
        user = self._caller(request)
        path = request.url.path
        method = request.method.upper()

        if user is None:
            return httpx.Response(401, json={"error": "unauthorized"})

        if path == "/api/me" and method == "GET":
            return httpx.Response(200, json=user)

        if path == "/api/projects" and method == "GET":
            owned = [p for p in self.projects.values() if p["owner"] == user["id"]]
            return httpx.Response(200, json={"items": owned})

        if path.startswith("/api/projects/") and path.endswith("/tasks") and method == "GET":
            pid = path.split("/")[3]
            items = [t for t in self.tasks.values() if t["projectId"] == pid and t["owner"] == user["id"]]
            return httpx.Response(200, json=items)

        if path.startswith("/api/projects/") and "/tasks/" in path and method == "GET":
            tid = path.split("/")[-1]
            t = self.tasks.get(tid)
            if t is None:
                return httpx.Response(404, json={"error": "missing"})
            if t["owner"] != user["id"]:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json=t)

        if path == "/api/docs" and method == "GET":
            owned = [d for d in self.docs.values() if d["owner"] == user["id"]]
            return httpx.Response(200, json={"data": owned})

        if path == "/api/docs" and method == "POST":
            body = json.loads(request.content.decode("utf-8") or "{}")
            self._seq += 1
            did = f"doc-{self._seq}"
            doc = {"id": did, "owner": user["id"], "title": body.get("title", "untitled"), "visibility": body.get("visibility", "private")}
            self.docs[did] = doc
            return httpx.Response(201, json=doc)

        if path.startswith("/api/docs/"):
            did = path.split("/")[-1]
            doc = self.docs.get(did)
            if doc is None:
                return httpx.Response(404, json={"error": "not found"})
            if method == "GET":
                if doc["owner"] != user["id"] and not self.vuln_read:
                    return httpx.Response(403, json={"error": "forbidden"})
                return httpx.Response(200, json=doc)
            if method == "PATCH":
                if doc["owner"] != user["id"] and not self.vuln_write:
                    return httpx.Response(403, json={"error": "forbidden"})
                body = json.loads(request.content.decode("utf-8") or "{}")
                doc.update(body)
                return httpx.Response(200, json=doc)
            if method == "DELETE":
                if doc["owner"] != user["id"] and not self.vuln_delete:
                    return httpx.Response(403, json={"error": "forbidden"})
                del self.docs[did]
                return httpx.Response(204)

        return httpx.Response(404, json={"error": "unknown"})


def _make_actors() -> list[Actor]:
    return [
        Actor(name="alice", role="member", tenant="org-a", auth=AuthConfig(type="bearer", static_value="tok-alice")),
        Actor(name="bob", role="member", tenant="org-b", auth=AuthConfig(type="bearer", static_value="tok-bob")),
    ]


def test_identity_binder_discovers_me_with_and_without_name_priors() -> None:
    api = _StatefulMockAPI()
    for enabled in (True, False):
        with HTTPClient(
            base_url="http://mock.local",
            actors=_make_actors(),
            budget=RequestBudget(50),
            openapi=MOCK_SPEC,
            transport=httpx.MockTransport(api.handler),
        ) as client:
            binder = IdentityBinder(client=client, openapi=MOCK_SPEC, priors=NamePriors(enabled=enabled))
            identities = binder.bootstrap()
            assert set(identities) == {"alice", "bob"}
            assert binder.endpoint is not None and binder.endpoint.path == "/api/me"
            assert binder.is_verified_pair("alice", "bob")
            assert binder.is_verified_pair("alice", "anonymous")
            assert "alice@org-a.test" in identities["alice"].unique_values
            if enabled:
                assert identities["alice"].server_role == "member"


def test_identity_binder_detects_duplicate_token_collision() -> None:
    api = _StatefulMockAPI()
    colliding_actors = [
        Actor(name="alice", auth=AuthConfig(type="bearer", static_value="tok-alice")),
        Actor(name="bob", auth=AuthConfig(type="bearer", static_value="tok-alice")),  # misconfigured duplicate!
    ]
    with HTTPClient(
        base_url="http://mock.local",
        actors=colliding_actors,
        budget=RequestBudget(20),
        openapi=MOCK_SPEC,
        transport=httpx.MockTransport(api.handler),
    ) as client:
        binder = IdentityBinder(client=client, openapi=MOCK_SPEC)
        binder.bootstrap()
        assert not binder.is_verified_pair("alice", "bob")


def test_live_acquisition_harvests_top_level_and_nested_resources() -> None:
    api = _StatefulMockAPI()
    with HTTPClient(
        base_url="http://mock.local",
        actors=_make_actors(),
        budget=RequestBudget(50),
        openapi=MOCK_SPEC,
        transport=httpx.MockTransport(api.handler),
    ) as client:
        binder = IdentityBinder(client=client, openapi=MOCK_SPEC)
        binder.bootstrap()
        pool = acquire_live_seeds(client=client, openapi=MOCK_SPEC, identity_binder=binder)
        doc = pool.find("doc-1")
        task = pool.find("task-9")
        assert doc is not None and doc.owner == "alice" and doc.item_path == "/api/docs/doc-1"
        assert task is not None and task.parent_id == "proj-1" and task.parent_path == "/api/projects/proj-1"


def test_trace_acquisition_and_query_carrier(tmp_path: Path) -> None:
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        json.dumps(
            {
                "actor": "alice",
                "method": "GET",
                "path": "/api/docs/doc-55",
                "query": {"format": "full"},
                "status": 200,
                "response_body": {"id": "doc-55", "title": "FromTrace"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    pool = SeedPool()
    queries = QueryCarrier()
    acquire_from_trace(trace_path=trace, openapi=MOCK_SPEC, seed_pool=pool, queries=queries)
    res = pool.find("doc-55")
    assert res is not None and res.owner == "alice"
    assert queries.queries_for("GET /api/docs/{id}", "alice") == {"format": "full"}
    assert queries.queries_for("GET /api/docs/{id}", "bob") == {"format": "full"}


def test_effect_observer_rejects_html_fallback_and_empty_body() -> None:
    obs = EffectObserver()
    probe = Probe("p1", "bob", "GET", "/api/docs/doc-1")
    html = Observation(probe, 200, body_text="<html><body>Not Found</body></html>", content_type="text/html")
    empty = Observation(probe, 200, body_text="{}", body_json={}, content_type="application/json")
    assert not obs.observe_read(html).has_effect
    assert obs.observe_read(html).detail == "HTML_FALLBACK"
    assert not obs.observe_read(empty).has_effect
    assert obs.observe_read(empty).detail == "EMPTY_BODY"


def test_experiment_runner_read_write_delete_and_guaranteed_cleanup() -> None:
    api = _StatefulMockAPI(vuln_read=True, vuln_write=True, vuln_delete=False)
    with HTTPClient(
        base_url="http://mock.local",
        actors=_make_actors(),
        budget=RequestBudget(200),
        openapi=MOCK_SPEC,
        transport=httpx.MockTransport(api.handler),
    ) as client:
        binder = IdentityBinder(client=client, openapi=MOCK_SPEC)
        binder.bootstrap()
        pool = acquire_live_seeds(client=client, openapi=MOCK_SPEC, identity_binder=binder)
        fixtures = FixtureManager(client=client, openapi=MOCK_SPEC)
        runner = ExperimentRunner(client=client, identity=binder, fixtures=fixtures)

        # 1. Vulnerable READ reproduced twice
        doc = pool.find("doc-1")
        assert doc is not None
        read_out = runner.run_read(resource=doc, tester="bob", repetitions=2)
        assert read_out.reproduced_effect
        assert len(read_out.treatment_observations) == 2

        # 2. Vulnerable WRITE on fresh independent fixtures + zero leftover fixtures after cleanup
        docs_before = set(api.docs.keys())
        write_out = runner.run_write(
            owner="alice",
            tester="bob",
            collection_path="/api/docs",
            changes={"title": "HackedByBob"},
            method="PATCH",
            repetitions=2,
            disposable=True,
        )
        assert write_out.reproduced_effect
        assert write_out.cleanup_ok
        assert set(api.docs.keys()) == docs_before

        # 3. Protected DELETE -> DENIED_REPRODUCED and surviving fixtures cleaned up by owner
        del_out = runner.run_delete(
            owner="alice",
            tester="bob",
            collection_path="/api/docs",
            repetitions=2,
            disposable=True,
        )
        assert del_out.reproduced_denial
        assert del_out.treatment_statuses == (403, 403)
        assert del_out.cleanup_ok
        assert set(api.docs.keys()) == docs_before


def test_downloaded_content_is_the_record_only_when_it_equals_the_owner_read() -> None:
    from falsifyrest.substrate.models import Resource

    obs = EffectObserver()
    res = Resource(resource_id="1", owner="alice", operation_path="/tasks/{t}/attachments/{a}",
                   item_path="/tasks/3/attachments/1")
    probe = Probe("p1", "alice", "GET", "/tasks/3/attachments/1")
    owner = Observation(probe, 200, body_text="Confirm dates.\n", content_type="text/plain")
    ctrl = obs.observe_read(owner, expected_resource=res)
    assert ctrl.has_effect and ctrl.detail == "OPAQUE_CONTENT"
    same = obs.observe_read(owner, expected_resource=res, control_fingerprint=ctrl.fingerprint)
    assert same.has_effect
    other = Observation(probe, 200, body_text="Some other file\n", content_type="text/plain")
    assert not obs.observe_read(other, expected_resource=res, control_fingerprint=ctrl.fingerprint).has_effect
