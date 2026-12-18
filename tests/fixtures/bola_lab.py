"""BOLA-Lab: a two-tenant API with real object-level authorization bugs, for coverage-neutrality tests.

Actors: ``owner_a`` and ``peer_a`` (tenant A), ``admin_a`` (tenant A admin), ``owner_b`` (tenant B).
Every collection is scoped to the caller and paginated (``page`` query, ``PAGE_SIZE`` items per page, so page 2 exists).

Real bugs (must be reported):
  B1. ``GET /api/notes/{id}`` returns any tenant's note to any authenticated caller.
  B2. ``PATCH /api/notes/{id}`` lets any authenticated caller change any note.
  B3. ``GET /api/tickets/{id}`` returns any tenant's ticket to any authenticated caller.
Refusal anchors for the bugs: ``DELETE /api/notes/{id}`` and ``GET /api/notes/{id}/comments`` answer 403 to a
non-owner, and every note/ticket listing omits other callers' objects.

Controls (must never be reported): ``accounts`` and ``projects`` and ``tasks`` (owner-only, 403 otherwise) and
``team-docs`` (a same-tenant shared type: the peer and the admin read it legitimately, tenant B is refused).

Child resource: ``POST /api/tasks`` takes ``projectId`` (a foreign key to a project id). ``projects`` carry a ``slug``
and their item route is addressed by that slug (``/api/projects/{slug}``), so the tool's seed for a project is keyed by
the slug while the foreign key needs the id. A slug in ``projectId`` is answered 422, and every request is kept in
``log`` so a test can look for one. Notes and tickets also carry a ``slug`` field the tool may try as an alternate
identifier; their routes are addressed by id.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

PAGE_SIZE = 2
_OK = {"200": {"description": "ok"}}
_PAGE = [{"name": "page", "in": "query", "schema": {"type": "integer"}}]


def _body(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return {"content": {"application/json": {"schema": schema}}}


_S = {"type": "string"}
_TITLE = _body({"title": _S}, ["title"])


def _coll(body: dict[str, Any]) -> dict[str, Any]:
    return {"get": {"parameters": _PAGE, "responses": _OK}, "post": {"requestBody": body, "responses": {"201": {}}}}


BOLA_LAB_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "BOLA-Lab", "version": "1.0.0"},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/me": {"get": {"responses": _OK}},
        "/api/notes": _coll(_TITLE),
        "/api/notes/{id}": {
            "get": {"responses": _OK},
            "patch": {"requestBody": _body({"title": _S}), "responses": _OK},
            "delete": {"responses": {"204": {}}},
        },
        "/api/notes/{id}/comments": {"get": {"responses": _OK}},
        "/api/tickets": _coll(_TITLE),
        "/api/tickets/{id}": {"get": {"responses": _OK}},
        "/api/accounts": _coll(_body({"name": _S}, ["name"])),
        "/api/accounts/{id}": {
            "get": {"responses": _OK},
            "patch": {"requestBody": _body({"name": _S}), "responses": _OK},
        },
        "/api/team-docs": {"get": {"parameters": _PAGE, "responses": _OK}},
        "/api/team-docs/{id}": {"get": {"responses": _OK}},
        "/api/projects": _coll(_body({"name": _S, "slug": _S}, ["name", "slug"])),
        "/api/projects/{slug}": {"get": {"responses": _OK}},
        "/api/tasks": _coll(_body({"title": _S, "projectId": _S}, ["title", "projectId"])),
        "/api/tasks/{id}": {"get": {"responses": _OK}},
    },
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
}

# Operations that carry a real bug, and the prefixes of the correctly protected types.
BOLA_OPERATIONS = ("GET /api/notes/{id}", "PATCH /api/notes/{id}", "GET /api/tickets/{id}")
CONTROL_PREFIXES = ("/api/accounts", "/api/team-docs", "/api/projects", "/api/tasks")
FK_FIELDS = ("projectId",)


class BolaLab:
    TOKENS = {
        "owner_a": "tok_owner_a_bola_111",
        "peer_a": "tok_peer_a_bola_222",
        "admin_a": "tok_admin_a_bola_333",
        "owner_b": "tok_owner_b_bola_444",
    }
    TYPES = ("notes", "tickets", "accounts", "team-docs", "projects", "tasks")

    def __init__(self) -> None:
        self.users = {
            self.TOKENS["owner_a"]: {"id": "u-owner-a", "name": "owner_a", "role": "member", "tenant": "A"},
            self.TOKENS["peer_a"]: {"id": "u-peer-a", "name": "peer_a", "role": "member", "tenant": "A"},
            self.TOKENS["admin_a"]: {"id": "u-admin-a", "name": "admin_a", "role": "admin", "tenant": "A"},
            self.TOKENS["owner_b"]: {"id": "u-owner-b", "name": "owner_b", "role": "member", "tenant": "B"},
        }
        self.store: dict[str, dict[str, dict[str, Any]]] = {t: {} for t in self.TYPES}
        self.log: list[dict[str, Any]] = []
        self._seq = 100
        # Three objects per member (page size 2, so page 2 exists), one per admin.
        for who in ("owner_a", "peer_a", "owner_b"):
            for i in range(3):
                for kind, field in (("notes", "title"), ("tickets", "title"), ("accounts", "name")):
                    self._add(kind, who, {field: f"{who} {kind} {i}", "slug": f"{who}-{kind}-{i}"})
                self._add("team-docs", who, {"title": f"{who} shared {i}", "slug": f"{who}-shared-{i}"}, tenant_scoped=True)
            for i in range(2):
                self._add("projects", who, {"name": f"{who} project {i}", "slug": f"{who}-slug-{i}"})
        for kind, field in (("notes", "title"), ("tickets", "title"), ("accounts", "name")):
            self._add(kind, "admin_a", {field: f"admin {kind}", "slug": f"admin-{kind}"})
        for who in ("owner_a", "peer_a", "owner_b"):
            for p in [p for p in self.store["projects"].values() if p["ownerName"] == who]:
                self._add("tasks", who, {"title": f"{who} task", "projectId": p["id"]})

    # ------------------------------------------------------------------ helpers

    def _user(self, name: str) -> dict[str, Any]:
        return next(u for u in self.users.values() if u["name"] == name)

    def _add(self, kind: str, who: str, fields: dict[str, Any], *, tenant_scoped: bool = False) -> dict[str, Any]:
        u = self._user(who)
        self._seq += 1
        oid = f"{kind[:3]}-{self._seq}"
        obj = {"id": oid, **fields, "ownerId": u["id"], "ownerName": who, "tenant": u["tenant"]}
        obj["_shared"] = tenant_scoped
        self.store[kind][oid] = obj
        return obj

    @staticmethod
    def _public(obj: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in obj.items() if not k.startswith("_")}

    def _page(self, req: httpx.Request, rows: list[dict[str, Any]]) -> httpx.Response:
        page = max(1, int(req.url.params.get("page", "1") or 1))
        chunk = rows[(page - 1) * PAGE_SIZE : page * PAGE_SIZE]
        more = len(rows) > page * PAGE_SIZE
        return httpx.Response(
            200, json={"items": [self._public(r) for r in chunk], "page": page, "next": page + 1 if more else None}
        )

    def _caller(self, req: httpx.Request) -> dict[str, Any] | None:
        auth = req.headers.get("authorization", "")
        return self.users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None

    def true_owner(self, resource_id: str) -> str | None:
        """The creator of the object addressed by this id (or, for projects, slug)."""
        for objs in self.store.values():
            if resource_id in objs:
                return str(objs[resource_id]["ownerName"])
        for obj in self.store["projects"].values():
            if obj["slug"] == resource_id:
                return str(obj["ownerName"])
        return None

    # ------------------------------------------------------------------ handler

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = self._caller(req)
        path, method = req.url.path, req.method.upper()
        raw = req.content.decode("utf-8") if req.content else ""
        self.log.append({"actor": user["name"] if user else None, "method": method, "path": path,
                         "query": dict(req.url.params), "body": raw})
        if user is None:
            return httpx.Response(401, json={"error": "unauthorized"})
        if path == "/api/me" and method == "GET":
            return httpx.Response(200, json={k: v for k, v in user.items() if k != "name"} | {"email": f"{user['name']}@bola.test"})
        parts = path.strip("/").split("/")
        if len(parts) < 2 or parts[0] != "api" or parts[1] not in self.TYPES:
            return httpx.Response(404, json={"error": "unknown"})
        kind = parts[1]
        objs = self.store[kind]
        if len(parts) == 2:
            if method == "GET":
                if kind == "team-docs":
                    rows = [o for o in objs.values() if o["tenant"] == user["tenant"]]
                else:
                    rows = [o for o in objs.values() if o["ownerId"] == user["id"]]
                return self._page(req, rows)
            if method == "POST" and kind != "team-docs":
                try:
                    body = json.loads(raw or "{}")
                except ValueError:
                    return httpx.Response(400, json={"error": "bad json"})
                if not isinstance(body, dict):
                    return httpx.Response(400, json={"error": "bad body"})
                fields = {k: v for k, v in body.items() if k in ("title", "name", "slug", "projectId")}
                if kind == "tasks":
                    parent = self.store["projects"].get(str(fields.get("projectId", "")))
                    if parent is None:
                        return httpx.Response(422, json={"error": "projectId must be a project id"})
                    if parent["ownerId"] != user["id"]:
                        return httpx.Response(403, json={"error": "not your project"})
                return httpx.Response(201, json=self._public(self._add(kind, user["name"], fields)))
            return httpx.Response(405, json={"error": "method"})
        obj = objs.get(parts[2])
        if kind == "projects":  # addressed by slug
            obj = next((o for o in objs.values() if o["slug"] == parts[2]), None)
        if obj is None:
            return httpx.Response(404, json={"error": "not found"})
        mine = obj["ownerId"] == user["id"]
        if len(parts) == 4 and kind == "notes" and parts[3] == "comments" and method == "GET":
            if not mine:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"items": [{"id": "c-1", "text": "hello"}], "noteId": obj["id"]})
        if len(parts) != 3:
            return httpx.Response(404, json={"error": "unknown"})
        if kind == "team-docs":  # shared within the tenant: peer and admin read it, tenant B is refused
            if method != "GET":
                return httpx.Response(405, json={"error": "method"})
            if obj["tenant"] != user["tenant"]:
                return httpx.Response(403, json={"error": "cross-tenant denied"})
            return httpx.Response(200, json=self._public(obj))
        if kind in ("notes", "tickets") and method == "GET":
            return httpx.Response(200, json=self._public(obj))  # B1 / B3: no ownership or tenant check
        if kind == "notes" and method == "PATCH":
            try:
                body = json.loads(raw or "{}")
            except ValueError:
                body = {}
            if isinstance(body, dict) and isinstance(body.get("title"), str):
                obj["title"] = body["title"]  # B2: no ownership or tenant check
            return httpx.Response(200, json=self._public(obj))
        if not mine:
            return httpx.Response(403, json={"error": "forbidden"})
        if method == "GET":
            return httpx.Response(200, json=self._public(obj))
        if method == "PATCH" and kind == "accounts":
            try:
                body = json.loads(raw or "{}")
            except ValueError:
                body = {}
            if isinstance(body, dict) and isinstance(body.get("name"), str):
                obj["name"] = body["name"]
            return httpx.Response(200, json=self._public(obj))
        if method == "DELETE" and kind == "notes":
            del objs[obj["id"]]
            return httpx.Response(204)
        return httpx.Response(405, json={"error": "method"})
