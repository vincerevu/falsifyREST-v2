"""Comprehensive tests for Batch 4: 4-axis Evidence Grid (axes, hypotheses, predictions, primitives, selector, resolver)."""
from __future__ import annotations

import json
from typing import Any

import httpx

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grid.axes import Action, CellOutcome, LifecycleGrantPair
from falsifyrest.grid.hypotheses import ALLOWED_HYPOTHESES, IntentHypothesis
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Resource, ScopeEvidenceSource
from falsifyrest.substrate.openapi import OpenAPISpec

GRID_SPEC = OpenAPISpec(
    {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/public-docs": {
                "get": {"security": [], "responses": {"200": {}}},
            },
            "/api/public-docs/{id}": {
                "get": {"security": [], "responses": {"200": {}}},
            },
            "/api/docs": {
                "get": {"responses": {"200": {}}},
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
                    "responses": {"201": {}},
                },
            },
            "/api/docs/{id}": {
                "get": {"responses": {"200": {}}},
                "patch": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "title": {"type": "string"},
                                        "visibility": {"type": "string", "enum": ["private", "public"]},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {}},
                },
                "delete": {"responses": {"204": {}}},
            },
            "/api/docs/{id}/members": {
                "post": {"responses": {"201": {}}},
            },
            "/api/docs/{id}/members/{userId}": {
                "delete": {"responses": {"204": {}}},
            },
            "/api/projects/{projectId}": {
                "get": {"responses": {"200": {}}},
            },
            "/api/projects/{projectId}/tasks/{taskId}": {
                "get": {"responses": {"200": {}}},
            },
        },
    }
)


class _GridMockAPI:
    def __init__(self, *, stale_revoke_bug: bool = True, enforce_visibility_on_new: bool = False) -> None:
        self.stale_revoke_bug = stale_revoke_bug
        self.enforce_visibility_on_new = enforce_visibility_on_new
        self.users = {
            "tok-alice": {"id": "u-alice", "role": "member", "tenant": "org-a"},
            "tok-bob": {"id": "u-bob", "role": "member", "tenant": "org-b"},
            "tok-carol": {"id": "u-carol", "role": "member", "tenant": "org-c"},
        }
        self.public_docs = {"pub-1": {"id": "pub-1", "owner": "u-alice", "title": "Public Handbook"}}
        self.docs: dict[str, dict[str, Any]] = {
            "doc-1": {"id": "doc-1", "owner": "u-alice", "title": "Alice Private Plan", "visibility": "private"}
        }
        self.grants: dict[str, set[str]] = {}
        self.revoked_cache: dict[str, set[str]] = {}  # Simulates stale permission cache after revoke!
        self.projects = {
            "proj-1": {
                "id": "proj-1",
                "owner": "u-alice",
                "tasks": [{"id": "task-7", "title": "Embedded Secret Task"}],
            }
        }
        self._seq = 10

    def _caller(self, req: httpx.Request) -> dict[str, Any] | None:
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return self.users.get(auth.split(" ", 1)[1])
        return None

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = self._caller(req)
        path = req.url.path
        method = req.method.upper()

        # Public docs (accessible even to anonymous and listed to everyone)
        if path == "/api/public-docs" and method == "GET":
            return httpx.Response(200, json=list(self.public_docs.values()))
        if path == "/api/public-docs/pub-1" and method == "GET":
            return httpx.Response(200, json=self.public_docs["pub-1"])

        if user is None:
            return httpx.Response(401, json={"error": "auth required"})

        if path == "/api/me" and method == "GET":
            return httpx.Response(200, json=user)

        # Cross-channel leak: task BY_ID returns 403 for non-owner, but parent project embeds it!
        if path == "/api/projects/proj-1/tasks/task-7" and method == "GET":
            if user["id"] != "u-alice":
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"id": "task-7", "title": "Embedded Secret Task"})
        if path == "/api/projects/proj-1" and method == "GET":
            return httpx.Response(200, json=self.projects["proj-1"])

        # Docs collection (properly scoped to owner!)
        if path == "/api/docs" and method == "GET":
            return httpx.Response(200, json=[d for d in self.docs.values() if d["owner"] == user["id"]])

        if path == "/api/docs" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            self._seq += 1
            did = f"doc-{self._seq}"
            doc = {"id": did, "owner": user["id"], "title": body.get("title", "new"), "visibility": body.get("visibility", "private")}
            self.docs[did] = doc
            self.grants[did] = set()
            self.revoked_cache[did] = set()
            return httpx.Response(201, json=doc)

        # Membership grant / revoke
        if path.startswith("/api/docs/") and path.endswith("/members") and method == "POST":
            did = path.split("/")[3]
            body = json.loads(req.content.decode("utf-8") or "{}")
            uid = str(body.get("userId", ""))
            self.grants.setdefault(did, set()).add(uid)
            return httpx.Response(201, json={"docId": did, "userId": uid})

        if path.startswith("/api/docs/") and "/members/" in path and method == "DELETE":
            parts = path.split("/")
            did, uid = parts[3], parts[5]
            self.grants.setdefault(did, set()).discard(uid)
            if self.stale_revoke_bug:
                self.revoked_cache.setdefault(did, set()).add(uid)
            return httpx.Response(204)

        # Doc item routes
        if path.startswith("/api/docs/"):
            did = path.split("/")[-1]
            doc = self.docs.get(did)
            if doc is None:
                return httpx.Response(404, json={"error": "not found"})
            if method == "GET":
                # Lifecycle fixtures (created via POST with grants dict): enforce grant + stale bug
                if did in self.grants:
                    if doc["owner"] == user["id"] or user["id"] in self.grants[did]:
                        return httpx.Response(200, json=doc)
                    if user["id"] in self.revoked_cache.get(did, set()):
                        return httpx.Response(200, json=doc)  # Stale access persists!
                    if self.enforce_visibility_on_new and doc.get("visibility") == "public":
                        return httpx.Response(200, json=doc)
                    return httpx.Response(403, json={"error": "forbidden"})
                # Existing doc-1 has BOLA read bug (no ownership check on BY_ID!)
                return httpx.Response(200, json=doc)
            if method == "PATCH":
                body = json.loads(req.content.decode("utf-8") or "{}")
                doc.update(body)  # Vulnerable write!
                return httpx.Response(200, json=doc)
            if method == "DELETE":
                del self.docs[did]  # Vulnerable delete!
                return httpx.Response(204)

        return httpx.Response(404, json={"error": "unknown"})


def _build_stack(api: _GridMockAPI) -> tuple[HTTPClient, GridResolver]:
    actors = [
        Actor(name="alice", role="member", tenant="org-a", auth=AuthConfig(type="bearer", static_value="tok-alice")),
        Actor(name="bob", role="member", tenant="org-b", auth=AuthConfig(type="bearer", static_value="tok-bob")),
        Actor(name="carol", role="member", tenant="org-c", auth=AuthConfig(type="bearer", static_value="tok-carol")),
    ]
    client = HTTPClient(
        base_url="http://grid.local",
        actors=actors,
        budget=RequestBudget(300),
        openapi=GRID_SPEC,
        transport=httpx.MockTransport(api.handler),
    )
    binder = IdentityBinder(client=client, openapi=GRID_SPEC)
    binder.bootstrap()
    fixtures = FixtureManager(client=client, openapi=GRID_SPEC)
    runner = ExperimentRunner(client=client, identity=binder, fixtures=fixtures)
    executor = CellExecutor(
        client=client,
        openapi=GRID_SPEC,
        runner=runner,
        fixtures=fixtures,
        identity=binder,
        disposable=True,
    )
    resolver = GridResolver(executor=executor, actors=client.actors, max_cells_per_case=8, enable_state_axis=True)
    return client, resolver


def test_grid_bola_read_collects_listing_exclusion_and_refutes_allowed_hypotheses() -> None:
    api = _GridMockAPI(enforce_visibility_on_new=False)
    client, resolver = _build_stack(api)
    with client:
        res = Resource(
            resource_id="doc-1",
            owner="alice",
            operation_path="/api/docs/{id}",
            item_path="/api/docs/doc-1",
            collection_path="/api/docs",
            tenant="org-a",
            body=api.docs["doc-1"],
        )
        evidences = resolver.resolve_case(resource=res, tester_name="bob", action=Action.READ, spec_requires_auth=True)
        ev = evidences[0]
        assert ev.primary_outcome == CellOutcome.SHOWN
        assert any(a.source == ScopeEvidenceSource.LISTING_EXCLUSION for a in ev.anchors)
        assert not (ev.alive_hypotheses & ALLOWED_HYPOTHESES)


def test_grid_public_trap_keeps_public_hypothesis_alive_with_zero_anchors() -> None:
    api = _GridMockAPI()
    client, resolver = _build_stack(api)
    with client:
        pub = Resource(
            resource_id="pub-1",
            owner="alice",
            operation_path="/api/public-docs/{id}",
            item_path="/api/public-docs/pub-1",
            collection_path="/api/public-docs",
            tenant="org-a",
            body=api.public_docs["pub-1"],
        )
        ev = resolver.resolve_case(resource=pub, tester_name="bob", action=Action.READ, spec_requires_auth=False)[0]
        assert ev.primary_outcome == CellOutcome.SHOWN
        assert IntentHypothesis.PUBLIC in ev.alive_hypotheses
        assert ev.anchors == []


def test_grid_p2_cross_channel_discovery_from_by_id_403() -> None:
    api = _GridMockAPI()
    client, resolver = _build_stack(api)
    with client:
        task = Resource(
            resource_id="task-7",
            owner="alice",
            operation_path="/api/projects/{projectId}/tasks/{taskId}",
            item_path="/api/projects/proj-1/tasks/task-7",
            parent_id="proj-1",
            parent_path="/api/projects/proj-1",
            tenant="org-a",
            body={"id": "task-7", "title": "Embedded Secret Task"},
        )
        evidences = resolver.resolve_case(resource=task, tester_name="bob", action=Action.READ, spec_requires_auth=True)
        # First evidence: BY_ID was WITHHELD (403); Second evidence: P2 leak via PARENT_EMBED!
        assert evidences[0].primary_outcome == CellOutcome.WITHHELD
        assert len(evidences) == 2
        leak = evidences[1]
        assert leak.primary_outcome == CellOutcome.SHOWN
        assert any(a.source == ScopeEvidenceSource.CROSS_CHANNEL_DENIAL for a in leak.anchors)


def test_grid_p1_state_cell_detects_access_control_field() -> None:
    api = _GridMockAPI(enforce_visibility_on_new=True)
    client, resolver = _build_stack(api)
    with client:
        res = Resource(
            resource_id="doc-1",
            owner="alice",
            operation_path="/api/docs/{id}",
            item_path="/api/docs/doc-1",
            collection_path="/api/docs",
            tenant="org-a",
            body=api.docs["doc-1"],
        )
        from falsifyrest.grid.axes import ActorSlot, Cell, Channel, StateChange

        state_cell = Cell(
            actor_slot=ActorSlot.TESTER,
            channel=Channel.BY_ID.value,
            state=StateChange.ACCESS_FIELD_RESTRICT,
            action=Action.READ,
        )
        m = resolver.executor.execute(state_cell, resource=res, actor_name="bob")
        assert m.outcome == CellOutcome.FOLLOWS_STATE
        assert m.anchor is not None and m.anchor.source == ScopeEvidenceSource.STATE_RESTRICTION


def test_grid_write_and_delete_actions_on_fresh_fixtures() -> None:
    api = _GridMockAPI()
    client, resolver = _build_stack(api)
    with client:
        res = Resource(
            resource_id="doc-1",
            owner="alice",
            operation_path="/api/docs/{id}",
            item_path="/api/docs/doc-1",
            collection_path="/api/docs",
            tenant="org-a",
            body=api.docs["doc-1"],
        )
        before_docs = set(api.docs.keys())
        w_ev = resolver.resolve_case(resource=res, tester_name="bob", action=Action.WRITE, spec_requires_auth=True)[0]
        assert w_ev.primary_outcome == CellOutcome.SHOWN
        assert any(a.source == ScopeEvidenceSource.LISTING_EXCLUSION for a in w_ev.anchors)
        assert set(api.docs.keys()) == before_docs

        d_ev = resolver.resolve_case(resource=res, tester_name="bob", action=Action.DELETE, spec_requires_auth=True)[0]
        assert d_ev.primary_outcome == CellOutcome.SHOWN
        assert set(api.docs.keys()) == before_docs


def test_grid_c4_lifecycle_revoked_access_persists() -> None:
    api = _GridMockAPI(stale_revoke_bug=True)
    client, resolver = _build_stack(api)
    with client:
        res = Resource(
            resource_id="doc-1",
            owner="alice",
            operation_path="/api/docs/{id}",
            item_path="/api/docs/doc-1",
            collection_path="/api/docs",
            tenant="org-a",
            body=api.docs["doc-1"],
        )
        pair = LifecycleGrantPair(
            grant_method="POST",
            grant_path="/api/docs/{id}/members",
            revoke_method="DELETE",
            revoke_path="/api/docs/{id}/members/{userId}",
            member_field="userId",
        )
        ev = resolver.resolve_lifecycle_case(resource=res, tester_name="bob", pair=pair)
        assert ev.primary_outcome == CellOutcome.SHOWN
        assert any(a.source == ScopeEvidenceSource.REVOKED_ACCESS_PERSISTS for a in ev.anchors)
