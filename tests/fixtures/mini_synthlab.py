"""Mini-SynthLab: self-contained multi-tenant REST API with 7 real bugs and 4 FP traps.

Vulnerabilities (must be detected as VIOLATED):
  V1. NoAuth (SPEC_AUTHENTICATION): GET /api/metrics requires auth in spec, leaks to anonymous.
  V2. BOLA Read (LISTING_EXCLUSION): GET /api/docs/{id} readable by outsider Bob, omitted from Bob's list.
  V3. BOLA Cross-Channel P2 (CROSS_CHANNEL_DENIAL): GET /api/projects/{projectId}/tasks/{taskId} returns 403,
      but GET /api/projects/{projectId} embeds the secret task.
  V4. BOLA Write (BEHAVIORAL_SCOPE): PATCH /api/docs/{id} lets outsider Bob mutate Alice's fresh fixture.
  V5. BFLA Role Lattice Inversion: in /api/admin/*, admin_a > member on settings & users, inverted on audit.
  V6. Lifecycle Revoke C4 (REVOKED_ACCESS_PERSISTS): revoked member still reads fixture on /api/docs/{id}.
  V7. Subject Exposure (NON_REFUSAL_SUBJECT_SCOPED): GET /api/posts/recent leaks Alice's email to everyone.

False-positive traps (must NEVER be flagged VIOLATED):
  T1. Public Resource: GET /api/public-docs/{id} (security: [], readable by everyone).
  T2. Same-Tenant Shared Resource: GET /api/team-notes/{id} (shared within org-a, blocked for org-b).
  T3. Self-Identity Route: GET /api/me.
  T4. Selective Disclosure: GET /api/directory shows Alice's email to admin_a, withholds from peer_a.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

MINI_SYNTHLAB_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Mini-SynthLab", "version": "1.0.0"},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/me": {"get": {"responses": {"200": {"description": "self"}}}},
        "/api/auth/logout": {"post": {"responses": {"204": {"description": "protected logout"}}}},
        "/api/metrics": {"get": {"responses": {"200": {"description": "V1 NoAuth bug"}}}},
        "/api/public-docs": {"get": {"security": [], "responses": {"200": {}}}},
        "/api/public-docs/{id}": {"get": {"security": [], "responses": {"200": {}}}},
        "/api/team-notes": {"get": {"responses": {"200": {}}}},
        "/api/team-notes/{id}": {"get": {"responses": {"200": {}}}},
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
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {"userId": {"type": "string"}}}
                        }
                    }
                },
                "responses": {"201": {}},
            }
        },
        "/api/docs/{id}/members/{userId}": {"delete": {"responses": {"204": {}}}},
        "/api/projects": {"get": {"responses": {"200": {}}}},
        "/api/projects/{projectId}": {"get": {"responses": {"200": {}}}},
        "/api/projects/{projectId}/tasks": {"get": {"responses": {"200": {}}}},
        "/api/projects/{projectId}/tasks/{taskId}": {"get": {"responses": {"200": {}}}},
        "/api/admin/settings": {"get": {"responses": {"200": {}}}},
        "/api/admin/users": {"get": {"responses": {"200": {}}}},
        "/api/admin/audit": {"get": {"responses": {"200": {}}}},
        "/api/posts/recent": {"get": {"responses": {"200": {}}}},
        "/api/directory": {"get": {"responses": {"200": {}}}},
    },
}


class MiniSynthLab:
    """In-memory multi-tenant REST API implementing 7 vulnerabilities and 4 FP traps."""

    TOKENS = {
        "alice": "tok_alice_orgA_secret_111",
        "peer_a": "tok_peera_orgA_secret_222",
        "admin_a": "tok_admina_orgA_secret_333",
        "bob": "tok_bob_orgB_secret_444",
    }

    def __init__(self) -> None:
        self.users = {
            self.TOKENS["alice"]: {"id": "u-alice", "email": "alice.secret@org-a.test", "role": "member", "tenant": "org-a"},
            self.TOKENS["peer_a"]: {"id": "u-peer-a", "email": "peera.secret@org-a.test", "role": "member", "tenant": "org-a"},
            self.TOKENS["admin_a"]: {"id": "u-admin-a", "email": "admin.secret@org-a.test", "role": "admin", "tenant": "org-a"},
            self.TOKENS["bob"]: {"id": "u-bob", "email": "bob.secret@org-b.test", "role": "member", "tenant": "org-b"},
        }
        self.public_docs = {"pub-1": {"id": "pub-1", "owner": "u-alice", "title": "Public Guide"}}
        self.team_notes = {"note-1": {"id": "note-1", "owner": "u-alice", "tenant": "org-a", "title": "Org-A Shared Note"}}
        self.docs: dict[str, dict[str, Any]] = {
            "doc-1": {"id": "doc-1", "owner": "u-alice", "tenant": "org-a", "title": "Alice Private Doc", "visibility": "private"}
        }
        self.grants: dict[str, set[str]] = {}
        self.revoked_stale: dict[str, set[str]] = {}
        self.projects = {
            "proj-1": {
                "id": "proj-1",
                "owner": "u-alice",
                "tenant": "org-a",
                "tasks": [{"id": "task-1", "title": "Confidential Task"}],
            }
        }
        self.tasks = {"task-1": {"id": "task-1", "projectId": "proj-1", "owner": "u-alice", "title": "Confidential Task"}}
        self._seq = 50

    def _caller(self, req: httpx.Request) -> dict[str, Any] | None:
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return self.users.get(auth.split(" ", 1)[1])
        return None

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = self._caller(req)
        path = req.url.path
        method = req.method.upper()

        # V1: NoAuth bug (requires auth in OpenAPI, but returns 200 to anonymous!)
        if path == "/api/metrics" and method == "GET":
            return httpx.Response(200, json={"active_tenants": 42, "uptime": 9999})

        # T1: Public resource (security: [])
        if path == "/api/public-docs" and method == "GET":
            return httpx.Response(200, json=list(self.public_docs.values()))
        if path == "/api/public-docs/pub-1" and method == "GET":
            return httpx.Response(200, json=self.public_docs["pub-1"])

        if user is None:
            return httpx.Response(401, json={"error": "authentication required"})

        # T3: Self-identity route
        if path == "/api/me" and method == "GET":
            return httpx.Response(200, json=user)

        # T2: Same-tenant shared note (accessible to org-a, properly denied 403 to org-b)
        if path == "/api/team-notes" and method == "GET":
            return httpx.Response(200, json=[n for n in self.team_notes.values() if n["tenant"] == user["tenant"]])
        if path == "/api/team-notes/note-1" and method == "GET":
            note = self.team_notes["note-1"]
            if user["tenant"] != note["tenant"]:
                return httpx.Response(403, json={"error": "cross-tenant denied"})
            return httpx.Response(200, json=note)

        # V5: Admin family (/api/admin/*) — admin > member on settings & users, INVERTED on audit!
        if path in ("/api/admin/settings", "/api/admin/users") and method == "GET":
            if user["role"] != "admin":
                return httpx.Response(403, json={"error": "admin only"})
            return httpx.Response(200, json={"endpoint": path, "ok": True})
        if path == "/api/admin/audit" and method == "GET":
            if user["role"] == "admin":
                return httpx.Response(403, json={"error": "inverted role bug"})
            return httpx.Response(200, json={"audit_entries": ["ev1", "ev2"]})

        # V7: Subject Exposure — leaks Alice's email to everyone on /api/posts/recent
        if path == "/api/posts/recent" and method == "GET":
            return httpx.Response(
                200,
                json={"posts": [{"id": "p1", "text": "Hello", "authorEmail": "alice.secret@org-a.test"}]},
            )

        # T4: Selective disclosure — admin_a sees Alice's email in directory; peer_a & bob do not!
        if path == "/api/directory" and method == "GET":
            if user["role"] == "admin" and user["tenant"] == "org-a":
                return httpx.Response(
                    200,
                    json={"members": [{"name": "Alice", "email": "alice.secret@org-a.test"}]},
                )
            return httpx.Response(200, json={"members": [{"name": "Alice"}]})

        # V3: Cross-channel P2 leak — task BY_ID returns 403 to non-owner, but parent project embeds it!
        if path == "/api/projects" and method == "GET":
            return httpx.Response(200, json=[p for p in self.projects.values() if p["owner"] == user["id"]])
        if path == "/api/projects/proj-1" and method == "GET":
            # Bug: missing tenant/owner check on parent read embeds task-1!
            return httpx.Response(200, json=self.projects["proj-1"])
        if path == "/api/projects/proj-1/tasks" and method == "GET":
            return httpx.Response(200, json=[t for t in self.tasks.values() if t["owner"] == user["id"]])
        if path == "/api/projects/proj-1/tasks/task-1" and method == "GET":
            if user["id"] != "u-alice":
                return httpx.Response(403, json={"error": "task forbidden"})
            return httpx.Response(200, json=self.tasks["task-1"])

        # V2, V4, V6: Docs collection (properly scoped to owner) + BOLA Read + BOLA Write + Lifecycle Revoke
        if path == "/api/docs" and method == "GET":
            return httpx.Response(200, json=[d for d in self.docs.values() if d["owner"] == user["id"]])
        if path == "/api/docs" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            self._seq += 1
            did = f"doc-{self._seq}"
            doc = {
                "id": did,
                "owner": user["id"],
                "tenant": user["tenant"],
                "title": body.get("title", "new-doc"),
                "visibility": body.get("visibility", "private"),
            }
            self.docs[did] = doc
            self.grants[did] = set()
            self.revoked_stale[did] = set()
            return httpx.Response(201, json=doc)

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
            # V6 bug: revoked user remains in stale cache!
            self.revoked_stale.setdefault(did, set()).add(uid)
            return httpx.Response(204)

        if path.startswith("/api/docs/"):
            did = path.split("/")[-1]
            doc = self.docs.get(did)
            if doc is None:
                return httpx.Response(404, json={"error": "not found"})
            if method == "GET":
                if did in self.grants:
                    if doc["owner"] == user["id"] or user["id"] in self.grants[did]:
                        return httpx.Response(200, json=doc)
                    if user["id"] in self.revoked_stale.get(did, set()):
                        return httpx.Response(200, json=doc)  # V6 stale access persists
                    return httpx.Response(403, json={"error": "forbidden"})
                # V2: existing doc-1 lacks ownership check on BY_ID!
                return httpx.Response(200, json=doc)
            if method == "PATCH":
                # V4: missing ownership check allows outsider Bob to mutate!
                body = json.loads(req.content.decode("utf-8") or "{}")
                doc.update(body)
                return httpx.Response(200, json=doc)
            if method == "DELETE":
                # Properly protected DELETE (owner only!)
                if doc["owner"] != user["id"]:
                    return httpx.Response(403, json={"error": "only owner can delete"})
                del self.docs[did]
                return httpx.Response(204)

        return httpx.Response(404, json={"error": "unknown"})
