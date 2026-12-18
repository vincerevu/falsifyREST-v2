"""Draft-Lab: a tiny single-tenant API where a same-tenant member can change a draft it cannot read.

``GET /api/drafts/{id}`` is owner-only (403 for others, or ``read_status``). ``PATCH /api/drafts/{id}`` has no
ownership check: any authenticated member may change any draft (the bug). The draft index lists every draft's id and
title to every member, so the grid's scope step finds no listing exclusion: the PATCH case ends without a refusal
anchor unless the item-read refusal of the same tester on the same draft is used.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

_ITEM_BODY = {"content": {"application/json": {"schema": {"type": "object", "properties": {"title": {"type": "string"}}}}}}

DRAFT_LAB_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Draft-Lab", "version": "1.0.0"},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/me": {"get": {"responses": {"200": {"description": "self"}}}},
        "/api/drafts": {
            "get": {"responses": {"200": {}}},
            "post": {"requestBody": _ITEM_BODY, "responses": {"201": {}}},
        },
        "/api/drafts/{id}": {
            "get": {"responses": {"200": {}}},
            "patch": {"requestBody": _ITEM_BODY, "responses": {"200": {}}},
        },
    },
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
}


class DraftLab:
    TOKENS = {"alice": "tok_alice_draft_1", "carol": "tok_carol_draft_2", "dave": "tok_dave_draft_3"}

    def __init__(self, *, read_status: int = 403) -> None:
        self.read_status = read_status
        self.users = {
            self.TOKENS["alice"]: {"id": "u-alice", "email": "alice@draft.test", "role": "member"},
            self.TOKENS["carol"]: {"id": "u-carol", "email": "carol@draft.test", "role": "member"},
            self.TOKENS["dave"]: {"id": "u-dave", "email": "dave@draft.test", "role": "member"},
        }
        self.drafts: dict[str, dict[str, Any]] = {
            "d-1": {"id": "d-1", "owner": "u-alice", "title": "Alice draft"},
        }
        self._seq = 10

    def _caller(self, req: httpx.Request) -> dict[str, Any] | None:
        auth = req.headers.get("authorization", "")
        return self.users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = self._caller(req)
        path, method = req.url.path, req.method.upper()
        if user is None:
            return httpx.Response(401, json={"error": "unauthorized"})
        if path == "/api/me" and method == "GET":
            return httpx.Response(200, json=user)
        if path == "/api/drafts" and method == "GET":
            # Every member sees the team's draft index (id and title), not the drafts themselves.
            return httpx.Response(200, json=[{"id": d["id"], "title": d["title"]} for d in self.drafts.values()])
        if path == "/api/drafts" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            self._seq += 1
            did = f"d-{self._seq}"
            self.drafts[did] = {"id": did, "owner": user["id"], "title": body.get("title", "t")}
            return httpx.Response(201, json=self.drafts[did])
        if path.startswith("/api/drafts/"):
            draft = self.drafts.get(path.rsplit("/", 1)[-1])
            if draft is None:
                return httpx.Response(404, json={"error": "not found"})
            if method == "GET":
                if draft["owner"] != user["id"]:
                    return httpx.Response(self.read_status, json={"error": "no access"})
                return httpx.Response(200, json=draft)
            if method == "PATCH":
                draft.update(json.loads(req.content.decode("utf-8") or "{}"))  # the bug: no ownership check
                return httpx.Response(200, json=draft)
        return httpx.Response(404, json={"error": "unknown"})
