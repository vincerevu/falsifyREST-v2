"""Offline integration tests covering real-world REST API quirks (Memos-style edge cases).

Verifies all 4 fixes without any lab-specific hardcoding or live network calls:
1. Balanced round-robin coverage across many seeds + creatorId owner attribution (no budget starvation).
2. Plain-string ``visibility`` / ``rowStatus`` (no OpenAPI enum) unblocked from FIELD_PRIVATE deadlock
   when LISTING_EXCLUSION exists, plus multi-field PATCH ``field:*`` and ``response_leak`` evidence tags.
3. DELETE confirmed via collection readback when server returns HTTP 500 on GET-after-DELETE.
4. POST sub-action (``POST /api/memo/{memoId}/organizer``) caught with refusal anchor + response_leak.
5. Truly public items remain 0 FP (REFUTED, never VIOLATED), and ``by_stage`` accounting matches total.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import (
    BudgetConfig,
    GlobalOraclesConfig,
    GridConfig,
    PriorsConfig,
    RunConfig,
    TargetConfig,
)
from falsifyrest.pipeline import run_scan
from falsifyrest.substrate.models import Actor, AuthConfig, EvidenceTier, Verdict, ViolationBasis

QUIRKY_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "QuirkyNotesAPI", "version": "1.0"},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/user/me": {"get": {"responses": {"200": {}}}},
        "/api/memo": {
            "get": {"security": [], "responses": {"200": {}}},
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["content"],
                                "properties": {
                                    "content": {"type": "string"},
                                    # Plain type: string (NO enum — mimics real OpenAPI specs!)
                                    "visibility": {"type": "string"},
                                    "rowStatus": {"type": "string"},
                                },
                            }
                        }
                    }
                },
                "responses": {"201": {}},
            },
        },
        "/api/memo/{memoId}": {
            "get": {"security": [], "responses": {"200": {}}},
            "patch": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "content": {"type": "string"},
                                    "rowStatus": {"type": "string"},
                                    "visibility": {"type": "string"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {}},
            },
            "delete": {"responses": {"200": {}}},
        },
        "/api/memo/{memoId}/organizer": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"pinned": {"type": "boolean"}},
                            }
                        }
                    }
                },
                "responses": {"200": {}},
            }
        },
        "/api/shortcut": {
            "get": {"responses": {"200": {}}},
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
                "responses": {"201": {}},
            },
        },
        "/api/shortcut/{shortcutId}": {
            "get": {"responses": {"200": {}}},
            "patch": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {"title": {"type": "string"}}}
                        }
                    }
                },
                "responses": {"200": {}},
            },
            "delete": {"responses": {"200": {}}},
        },
        "/api/public-memo": {"get": {"security": [], "responses": {"200": {}}}},
        "/api/public-memo/{id}": {"get": {"security": [], "responses": {"200": {}}}},
    },
}


class _QuirkyNotesAPI:
    """In-memory API with 35 memos + shortcuts + DELETE->500 + response_leak + POST organizer."""

    def __init__(self) -> None:
        self.users = {
            "tok-host": {"id": "1", "role": "HOST", "username": "labhost"},
            "tok-alice": {"id": "2", "role": "USER", "username": "owner_a"},
            "tok-bob": {"id": "3", "role": "USER", "username": "outsider"},
        }
        # 35 memos: 30 owned by labhost + 5 owned by owner_a (would starve other endpoints without balancing!)
        self.memos: dict[str, dict[str, Any]] = {}
        for i in range(1, 31):
            self.memos[str(i)] = {
                "id": i,
                "creatorId": "1",
                "content": f"Host confidential memo content #{i}",
                "visibility": "PRIVATE",
                "rowStatus": "NORMAL",
                "pinned": False,
            }
        for i in range(31, 36):
            self.memos[str(i)] = {
                "id": i,
                "creatorId": "2",
                "content": f"Alice confidential memo content #{i}",
                "visibility": "PRIVATE",
                "rowStatus": "NORMAL",
                "pinned": False,
            }
        self.shortcuts: dict[str, dict[str, Any]] = {
            "901": {"id": 901, "creatorId": "2", "title": "Alice private shortcut"}
        }
        self.public_memos: dict[str, dict[str, Any]] = {
            "700": {"id": 700, "creatorId": "1", "content": "Public welcome announcement", "visibility": "PUBLIC"}
        }
        self._seq = 1000

    def _caller(self, req: httpx.Request) -> dict[str, Any] | None:
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return self.users.get(auth.split(" ", 1)[1])
        return None

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = self._caller(req)
        path = req.url.path
        method = req.method.upper()

        # Truly public memo (readable by anonymous & listed to everyone -> 0 FP trap!)
        if path == "/api/public-memo" and method == "GET":
            return httpx.Response(200, json={"data": list(self.public_memos.values())})
        if path == "/api/public-memo/700" and method == "GET":
            return httpx.Response(200, json={"data": self.public_memos["700"]})

        if path == "/api/memo" and method == "GET":
            if user is None:
                return httpx.Response(200, json={"data": []})
            # Listing properly scopes private memos to their creator!
            owned = [m for m in self.memos.values() if m["creatorId"] == user["id"]]
            return httpx.Response(200, json={"data": owned})

        if path.startswith("/api/memo/") and not path.endswith("/organizer") and method == "GET":
            mid = path.split("/")[-1]
            memo = self.memos.get(mid)
            if memo is None:
                # Real-world quirk (like Memos 0.9.0): returns HTTP 500 instead of 404 after DELETE!
                return httpx.Response(500, json={"message": "Failed to find memo by ID"})
            if user is None:
                return httpx.Response(401, json={"error": "private memo"})
            # Vulnerable BOLA read for authenticated users!
            return httpx.Response(200, json={"data": memo})

        if user is None:
            return httpx.Response(401, json={"error": "auth required"})

        if path == "/api/user/me" and method == "GET":
            return httpx.Response(200, json={"data": user})

        if path == "/api/memo" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            self._seq += 1
            mid = str(self._seq)
            memo = {
                "id": self._seq,
                "creatorId": user["id"],
                "content": body.get("content", f"Owner secret body {mid}"),
                "visibility": "PRIVATE",
                "rowStatus": "NORMAL",
                "pinned": False,
            }
            self.memos[mid] = memo
            return httpx.Response(201, json={"data": memo})

        if path.startswith("/api/memo/") and path.endswith("/organizer") and method == "POST":
            mid = path.split("/")[3]
            memo = self.memos.get(mid)
            if memo is None:
                return httpx.Response(404, json={"error": "missing"})
            body = json.loads(req.content.decode("utf-8") or "{}")
            # Vulnerable POST sub-action: any user can pin & response leaks owner's memo content!
            memo["pinned"] = bool(body.get("pinned", True))
            return httpx.Response(200, json={"data": memo})

        if path.startswith("/api/memo/"):
            mid = path.split("/")[-1]
            memo = self.memos.get(mid)
            if memo is None:
                return httpx.Response(500, json={"message": "not found"})
            if method == "PATCH":
                body = json.loads(req.content.decode("utf-8") or "{}")
                # Vulnerable multi-field PATCH + response_leak returns full owner memo!
                for k in ("content", "rowStatus", "visibility"):
                    if k in body:
                        memo[k] = body[k]
                return httpx.Response(200, json={"data": memo})
            if method == "DELETE":
                # Vulnerable BOLA DELETE!
                del self.memos[mid]
                return httpx.Response(200, json={"data": True})

        if path == "/api/shortcut" and method == "GET":
            owned = [s for s in self.shortcuts.values() if s["creatorId"] == user["id"]]
            return httpx.Response(200, json={"data": owned})

        if path == "/api/shortcut" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            self._seq += 1
            sid = str(self._seq)
            sc = {"id": self._seq, "creatorId": user["id"], "title": body.get("title", "new-shortcut")}
            self.shortcuts[sid] = sc
            return httpx.Response(201, json={"data": sc})

        if path.startswith("/api/shortcut/"):
            sid = path.split("/")[-1]
            sc = self.shortcuts.get(sid)
            if sc is None:
                return httpx.Response(500, json={"message": "shortcut gone"})
            if method == "GET":
                return httpx.Response(200, json={"data": sc})
            if method == "PATCH":
                body = json.loads(req.content.decode("utf-8") or "{}")
                sc.update(body)
                return httpx.Response(200, json={"data": sc})
            if method == "DELETE":
                del self.shortcuts[sid]
                return httpx.Response(200, json={"data": True})

        return httpx.Response(404, json={"error": "unknown"})


def test_realworld_quirks_balanced_coverage_non_enum_patch_delete_500_and_post_organizer(
    tmp_path: Path,
) -> None:
    spec_path = tmp_path / "quirky-openapi.json"
    spec_path.write_text(json.dumps(QUIRKY_SPEC), encoding="utf-8")
    api = _QuirkyNotesAPI()

    cfg = RunConfig(
        target=TargetConfig(base_url="http://quirky.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "run-out",
        actors=(
            Actor("labhost", role="admin", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-host")),
            Actor("owner_a", role="member", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-alice")),
            Actor("outsider", role="member", tenant="t3", auth=AuthConfig(type="bearer", static_value="tok-bob")),
        ),
        budget=BudgetConfig(max_requests=1500, timeout_seconds=120.0),
        grid=GridConfig(
            enable_write_delete=True,
            enable_state_axis=True,
            enable_lifecycle_revoke=False,
            # This test checks refusal anchoring; the owner-field tier (on in the fixed method) is tested elsewhere.
            allow_non_refusal_owner_field=False,
            max_cells_per_case=8,
            max_seeds_per_operation=2,
            max_write_fields=3,
        ),
        global_oracles=GlobalOraclesConfig(role_lattice=True, subject_exposure=True),
        priors=PriorsConfig(enable_name_priors=True),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(api.handler))
    assert summary.stopped_early is None

    violated = [f for f in summary.findings if f.verdict == Verdict.VIOLATED]
    violated_ops = {f.operation for f in violated}

    # 1. Balanced round-robin covered BOTH /api/memo/* AND /api/shortcut/* despite 35 memos!
    assert "GET /api/memo/{memoId}" in violated_ops
    assert "PATCH /api/memo/{memoId}" in violated_ops
    assert "DELETE /api/memo/{memoId}" in violated_ops
    assert "POST /api/memo/{memoId}/organizer" in violated_ops
    assert "GET /api/shortcut/{shortcutId}" in violated_ops
    assert "PATCH /api/shortcut/{shortcutId}" in violated_ops
    assert "DELETE /api/shortcut/{shortcutId}" in violated_ops

    # 2. All of these are refusal-anchored (LISTING_EXCLUSION), NOT stuck in SUSPECTED!
    for f in violated:
        if f.operation.startswith(("GET /api/memo/", "PATCH /api/memo/", "DELETE /api/memo/", "POST /api/memo/")):
            assert f.violation_basis == ViolationBasis.BEHAVIORAL_SCOPE
            assert f.evidence_tier == EvidenceTier.REFUSAL_ANCHORED

    # 3. Multi-field PATCH recorded field:content, field:rowStatus, field:visibility AND response_leak!
    patch_memo_evidence: set[str] = set()
    for c in summary.cases:
        if c.operation == "PATCH /api/memo/{memoId}" and c.verdict == Verdict.VIOLATED:
            patch_memo_evidence.update(c.measurements.get("evidence") or [])
    assert {"field:content", "field:rowStatus", "field:visibility", "response_leak"}.issubset(patch_memo_evidence)

    # 4. DELETE confirmed despite HTTP 500 on GET-after-DELETE, with 'deleted' evidence tag!
    delete_memo_cases = [c for c in summary.cases if c.operation == "DELETE /api/memo/{memoId}" and c.verdict == Verdict.VIOLATED]
    assert delete_memo_cases
    assert all("deleted" in (c.measurements.get("evidence") or []) for c in delete_memo_cases)

    # 5. POST sub-action (/organizer) caught with response_leak!
    org_cases = [c for c in summary.cases if c.operation == "POST /api/memo/{memoId}/organizer" and c.verdict == Verdict.VIOLATED]
    assert org_cases
    assert any("response_leak" in (c.measurements.get("evidence") or []) for c in org_cases)

    # 6. Public memo trap produced ZERO VIOLATED findings!
    assert "GET /api/public-memo/{id}" not in violated_ops
    assert "GET /api/public-memo" not in violated_ops

    # 7. Manifest includes exact by_stage HTTP accounting summing to budget.used + provenance!
    manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    by_stage = manifest["budget"]["by_stage"]
    assert sum(by_stage.values()) == manifest["budget"]["used"]
    assert manifest["operation_count"] == 14
    assert manifest["openapi_sha256"] is not None
    assert manifest["state_reset"]["status"] == "NOT_RECORDED"


def test_observe_delete_rejects_transient_500_when_resource_still_in_collection() -> None:
    from falsifyrest.engine.observer import EffectObserver
    from falsifyrest.substrate.models import Observation, Probe

    obs = EffectObserver()
    p_del = Probe("p1", "bob", "DELETE", "/api/memo/42")
    p_get = Probe("p2", "alice", "GET", "/api/memo/42")
    p_col = Probe("p3", "alice", "GET", "/api/memo")

    del_ok = Observation(p_del, 200, body_text='{"ok": true}', body_json={"ok": True}, content_type="application/json")
    before = Observation(p_get, 200, body_text='{"id": 42}', body_json={"id": 42}, content_type="application/json")
    after_500 = Observation(p_get, 500, body_text='{"error": "transient"}', body_json={"error": "transient"}, content_type="application/json")

    # Without collection readback confirming removal, HTTP 500 alone MUST NOT count as deleted
    assert not obs.observe_delete(del_ok, before, after_500, resource_id="42").has_effect

    # If collection still contains id 42, MUST NOT count as deleted
    col_still_there = Observation(p_col, 200, body_text='{"data": [{"id": 42}]}', body_json={"data": [{"id": 42}]}, content_type="application/json")
    assert not obs.observe_delete(del_ok, before, after_500, resource_id="42", collection_after_obs=col_still_there).has_effect

    # Only when collection readback confirms id 42 is gone does it confirm deletion
    col_gone = Observation(p_col, 200, body_text='{"data": [{"id": 99}]}', body_json={"data": [{"id": 99}]}, content_type="application/json")
    confirmed = obs.observe_delete(del_ok, before, after_500, resource_id="42", collection_after_obs=col_gone)
    assert confirmed.has_effect
    assert confirmed.evidence_tags == ("deleted",)
