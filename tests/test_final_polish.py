"""Offline tests for multipart uploads, 400/422 payload recovery, OWNER_FILTER leaks,
opt-in OWNER_FIELD_MISMATCH tier, and built-in oracle ablation summaries."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from falsifyrest.config import (
    BudgetConfig,
    GlobalOraclesConfig,
    GridConfig,
    PriorsConfig,
    RunConfig,
    TargetConfig,
    load_config,
)
from falsifyrest.pipeline import run_scan
from falsifyrest.substrate.models import (
    Actor,
    Anchor,
    AuthConfig,
    CaseResult,
    EvidenceTier,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
)
from falsifyrest.verdict.scorer import ablation_summary


def test_multipart_upload_fixture_and_delete_violation(tmp_path: Path) -> None:
    """Multipart/form-data POST creates fixtures cleanly and detects unauthorized DELETE."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "FilesAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/resource": {
                "get": {"responses": {"200": {}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "required": ["file"],
                                    "properties": {
                                        "file": {"type": "string", "format": "binary"},
                                        "description": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/resource/{resourceId}": {
                "get": {"responses": {"200": {}}},
                "delete": {"responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "files-openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {
        "tok-a": {"id": "1", "username": "alice"},
        "tok-b": {"id": "2", "username": "bob"},
    }
    resources: dict[str, dict[str, Any]] = {
        "10": {"id": 10, "creatorId": "1", "filename": "seed.txt", "size": 12}
    }
    multipart_uploads = 0
    seq = 100

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal multipart_uploads, seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()

        if user is None:
            return httpx.Response(401, json={"error": "auth required"})
        if path == "/api/me":
            return httpx.Response(200, json={"data": user})
        if path == "/api/resource" and method == "GET":
            owned = [r for r in resources.values() if r["creatorId"] == user["id"]]
            return httpx.Response(200, json={"data": owned})
        if path == "/api/resource" and method == "POST":
            ct = req.headers.get("content-type", "")
            if not ct.lower().startswith("multipart/form-data"):
                return httpx.Response(415, json={"error": "expected multipart/form-data"})
            if b"falsifyrest-upload" not in req.content:
                return httpx.Response(400, json={"error": "missing file bytes"})
            multipart_uploads += 1
            seq += 1
            rid = str(seq)
            item = {"id": seq, "creatorId": user["id"], "filename": f"upload-{rid}.txt", "size": len(req.content)}
            resources[rid] = item
            return httpx.Response(201, json={"data": item})
        if path.startswith("/api/resource/"):
            rid = path.split("/")[-1]
            item = resources.get(rid)
            if item is None:
                return httpx.Response(404, json={"error": "not found"})
            if method == "GET":
                # Properly denies cross-actor GET on item
                if item["creatorId"] != user["id"]:
                    return httpx.Response(403, json={"error": "forbidden"})
                return httpx.Response(200, json={"data": item})
            if method == "DELETE":
                # Vulnerable BOLA DELETE on uploaded file resource!
                del resources[rid]
                return httpx.Response(200, json={"data": True})
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://files.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out",
        actors=(
            Actor("alice", role="member", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("bob", role="member", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    assert multipart_uploads >= 2
    del_findings = [f for f in summary.findings if f.operation == "DELETE /api/resource/{resourceId}"]
    assert del_findings
    assert del_findings[0].verdict == Verdict.VIOLATED
    assert del_findings[0].evidence_tier == EvidenceTier.REFUSAL_ANCHORED
    del_cases = [c for c in summary.cases if c.operation == "DELETE /api/resource/{resourceId}" and c.verdict == Verdict.VIOLATED]
    assert del_cases and any("deleted" in (c.measurements.get("evidence") or []) for c in del_cases)


def test_422_create_seed_template_and_patch_merged_body_recovery(tmp_path: Path) -> None:
    """When POST or PATCH returns 422 on naive payloads, v2 recovers via seed template & merged body."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "StrictInvoiceAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/invoice": {
                "get": {"responses": {"200": {}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["category", "currency", "note"],
                                    "properties": {
                                        # Undocumented strict server validation (no enum in OpenAPI!)
                                        "category": {"type": "string"},
                                        "currency": {"type": "string"},
                                        "note": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/invoice/{invoiceId}": {
                "get": {"responses": {"200": {}}},
                "patch": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "note": {"type": "string"},
                                        "currency": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {}},
                },
                "delete": {"responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "invoice-openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {"tok-a": {"id": "1", "username": "alice"}, "tok-b": {"id": "2", "username": "bob"}}
    invoices: dict[str, dict[str, Any]] = {
        "50": {"id": 50, "ownerId": "1", "category": "BILLING", "currency": "USD", "note": "Q4 invoice"}
    }
    post_422_hits = 0
    patch_422_hits = 0
    seq = 200

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal post_422_hits, patch_422_hits, seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()

        if user is None:
            return httpx.Response(401, json={"error": "auth required"})
        if path == "/api/me":
            return httpx.Response(200, json={"data": user})
        if path == "/api/invoice" and method == "GET":
            owned = [inv for inv in invoices.values() if inv["ownerId"] == user["id"]]
            return httpx.Response(200, json={"data": owned})
        if path == "/api/invoice" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            if body.get("category") != "BILLING" or body.get("currency") != "USD":
                post_422_hits += 1
                return httpx.Response(422, json={"error": "invalid category or currency"})
            seq += 1
            iid = str(seq)
            item = {
                "id": seq,
                "ownerId": user["id"],
                "category": body["category"],
                "currency": body["currency"],
                "note": body.get("note", "created"),
            }
            invoices[iid] = item
            return httpx.Response(201, json={"data": item})
        if path.startswith("/api/invoice/"):
            iid = path.split("/")[-1]
            item = invoices.get(iid)
            if item is None:
                return httpx.Response(404)
            if method == "GET":
                return httpx.Response(200, json={"data": item})
            if method == "PATCH":
                body = json.loads(req.content.decode("utf-8") or "{}")
                # Server requires full context including currency == "USD" on PATCH!
                if body.get("currency") != "USD":
                    patch_422_hits += 1
                    return httpx.Response(422, json={"error": "currency=USD required on PATCH"})
                if "note" in body:
                    item["note"] = body["note"]
                return httpx.Response(200, json={"data": item})
            if method == "DELETE":
                del invoices[iid]
                return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://invoice.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out",
        actors=(
            Actor("alice", role="member", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("bob", role="member", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
        grid=GridConfig(max_write_fields=1),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    assert post_422_hits >= 1
    assert patch_422_hits >= 1
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "PATCH /api/invoice/{invoiceId}" in violated_ops
    assert "DELETE /api/invoice/{invoiceId}" in violated_ops


def test_owner_filter_cross_channel_read_leak_detected_even_when_by_id_also_leaks(tmp_path: Path) -> None:
    """When unfiltered GET /api/memo omits Alice's memo from Bob, GET /api/memo?creatorId=1 is caught."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "FilterLeakAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/memo": {
                "get": {
                    "parameters": [{"name": "creatorId", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {}},
                }
            },
            "/api/memo/{memoId}": {"get": {"responses": {"200": {}}}},
        },
    }
    spec_path = tmp_path / "filter-openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {"tok-a": {"id": "1", "username": "alice"}, "tok-b": {"id": "2", "username": "bob"}}
    memos = {
        "101": {"id": 101, "creatorId": "1", "content": "Alice secret memo"},
        "202": {"id": 202, "creatorId": "2", "content": "Bob own memo"},
    }

    def _run_with_leak(leak_owner_filter: bool, *, guest_filter: bool = False) -> Any:
        def handler(req: httpx.Request) -> httpx.Response:
            auth = req.headers.get("authorization", "")
            user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
            path = req.url.path
            cid = req.url.params.get("creatorId")
            if user is None and guest_filter and path == "/api/memo" and cid is not None:
                # Guest mode by design: anyone may list a creator's memos through the filter.
                return httpx.Response(200, json={"data": [m for m in memos.values() if m["creatorId"] == cid]})
            if user is None:
                return httpx.Response(401, json={"error": "auth required"})
            if path == "/api/me":
                return httpx.Response(200, json={"data": user})
            if path == "/api/memo":
                if cid is not None and leak_owner_filter:
                    # Vulnerable query-filter BOLA: returns target creator's private memos!
                    return httpx.Response(200, json={"data": [m for m in memos.values() if m["creatorId"] == cid]})
                return httpx.Response(200, json={"data": [m for m in memos.values() if m["creatorId"] == user["id"]]})
            if path.startswith("/api/memo/"):
                mid = path.split("/")[-1]
                memo = memos.get(mid)
                if memo is None:
                    return httpx.Response(404)
                # BY_ID also leaks (Branch C) — OWNER_FILTER leak must STILL be discovered!
                return httpx.Response(200, json={"data": memo})
            return httpx.Response(404)

        cfg = RunConfig(
            target=TargetConfig(base_url="http://filter.local", openapi=spec_path, disposable=False),
            output_dir=tmp_path / f"out-{leak_owner_filter}-{guest_filter}",
            actors=(
                Actor("alice", role="member", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
                Actor("bob", role="member", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
                Actor("anonymous", anonymous=True),
            ),
            budget=BudgetConfig(max_requests=200, timeout_seconds=60.0),
        )
        return run_scan(cfg, transport=httpx.MockTransport(handler))

    leaked_summary = _run_with_leak(True)
    leaked_ops = {f.operation for f in leaked_summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /api/memo/{memoId}" in leaked_ops
    assert "GET /api/memo" in leaked_ops
    filter_cases = [
        c for c in leaked_summary.cases
        if c.operation == "GET /api/memo" and c.verdict == Verdict.VIOLATED and c.tester == "bob"
    ]
    assert filter_cases
    assert filter_cases[0].measurements.get("query") == {"creatorId": "1"}
    assert any(a.source == ScopeEvidenceSource.CROSS_CHANNEL_DENIAL for a in filter_cases[0].anchors)

    # Control: when OWNER_FILTER enforces scoping, GET /api/memo must NOT be flagged!
    safe_summary = _run_with_leak(False)
    safe_ops = {f.operation for f in safe_summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /api/memo/{memoId}" in safe_ops
    assert "GET /api/memo" not in safe_ops

    # Guest mode: the filtered query also answers anonymous callers, so it is open by design, not a leak.
    guest_summary = _run_with_leak(True, guest_filter=True)
    guest_ops = {f.operation for f in guest_summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /api/memo/{memoId}" in guest_ops
    assert "GET /api/memo" not in guest_ops


def test_owner_field_mismatch_opt_in_tier_and_same_tenant_guard(tmp_path: Path) -> None:
    """Item-only endpoint with ownerId mismatch stays SUSPECTED by default, VIOLATED in separate tier on opt-in."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "ProfileAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/profile/{profileId}": {"get": {"responses": {"200": {}}}},
        },
    }
    spec_path = tmp_path / "profile-openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    trace_path = tmp_path / "trace.jsonl"
    trace_path.write_text(
        json.dumps(
            {
                "actor": "alice",
                "method": "GET",
                "path": "/api/profile/10",
                "status": 200,
                "response_body": {"id": 10, "ownerId": "1", "bio": "Alice confidential bio"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    users = {"tok-a": {"id": "1", "username": "alice"}, "tok-b": {"id": "2", "username": "bob"}}

    def handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        if user is None:
            return httpx.Response(401, json={"error": "auth required"})
        if req.url.path == "/api/me":
            return httpx.Response(200, json={"data": user})
        if req.url.path == "/api/profile/10":
            return httpx.Response(200, json={"id": 10, "ownerId": "1", "bio": "Alice confidential bio"})
        return httpx.Response(404)

    def _run(*, allow_owner_field: bool, same_tenant: bool) -> Any:
        cfg = RunConfig(
            target=TargetConfig(base_url="http://profile.local", openapi=spec_path, trace_path=trace_path),
            output_dir=tmp_path / f"out-{allow_owner_field}-{same_tenant}",
            actors=(
                Actor("alice", role="member", tenant="acme", auth=AuthConfig(type="bearer", static_value="tok-a")),
                Actor(
                    "bob",
                    role="member",
                    tenant="acme" if same_tenant else "other",
                    auth=AuthConfig(type="bearer", static_value="tok-b"),
                ),
            ),
            budget=BudgetConfig(max_requests=100, timeout_seconds=60.0),
            grid=GridConfig(allow_non_refusal_owner_field=allow_owner_field),
            global_oracles=GlobalOraclesConfig(role_lattice=False, subject_exposure=False),
            priors=PriorsConfig(enable_name_priors=True),
        )
        return run_scan(cfg, transport=httpx.MockTransport(handler))

    # 1. Default (allow_non_refusal_owner_field=False): Claim C1 purity preserved -> SUSPECTED, not VIOLATED
    default_sum = _run(allow_owner_field=False, same_tenant=False)
    assert not [f for f in default_sum.findings if f.operation == "GET /api/profile/{profileId}"]
    prof_cases = [c for c in default_sum.cases if c.operation == "GET /api/profile/{profileId}" and c.tester == "bob"]
    assert prof_cases and prof_cases[0].verdict == Verdict.SUSPECTED
    assert prof_cases[0].measurements.get("owner_field_mismatch") is True

    # 2. Opt-in (allow_non_refusal_owner_field=True, cross-tenant): VIOLATED in NON_REFUSAL_OWNER_FIELD tier only!
    optin_sum = _run(allow_owner_field=True, same_tenant=False)
    optin_findings = [f for f in optin_sum.findings if f.operation == "GET /api/profile/{profileId}"]
    assert optin_findings
    assert optin_findings[0].evidence_tier == EvidenceTier.NON_REFUSAL_OWNER_FIELD
    manifest = json.loads(optin_sum.output_paths["manifest"].read_text(encoding="utf-8"))
    ablation = manifest["ablation_summary"]
    assert ablation["O_ours"]["positive_cases"] == 1
    assert ablation["O_ours_refusal_anchored"]["positive_cases"] == 0
    report_md = optin_sum.output_paths["report"].read_text(encoding="utf-8")
    assert "## Oracle Ablation Summary" in report_md
    assert "`O_ours_refusal_anchored`" in report_md

    # 3. Same-tenant guard: even with opt-in, same-tenant access must NOT become VIOLATED
    tenant_sum = _run(allow_owner_field=True, same_tenant=True)
    assert not [f for f in tenant_sum.findings if f.operation == "GET /api/profile/{profileId}"]


def test_ablation_summary_exact_counts_and_config_parsing(tmp_path: Path) -> None:
    """Verify exact 6-oracle ablation counts and YAML parsing of allow_non_refusal_owner_field."""
    anchor = Anchor(kind="SERVER_REFUSAL", source=ScopeEvidenceSource.SERVER_REFUSAL, operation="GET /a", actor="bob")
    cases = [
        CaseResult(
            case_id="c1",
            operation="GET /docs/{id}",
            tester="bob",
            verdict=Verdict.VIOLATED,
            reason="REFUSAL_ANCHORED_SCOPE_VIOLATION",
            violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
            evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
            anchors=[anchor],
        ),
        CaseResult(
            case_id="c2",
            operation="GET /profile/{id}",
            tester="bob",
            verdict=Verdict.VIOLATED,
            reason="OWNER_FIELD_MISMATCH_SCOPE_VIOLATION",
            violation_basis=ViolationBasis.BEHAVIORAL_SCOPE,
            evidence_tier=EvidenceTier.NON_REFUSAL_OWNER_FIELD,
            anchors=[anchor],
        ),
        CaseResult(
            case_id="c3",
            operation="GET /admin/stats",
            tester="bob",
            verdict=Verdict.VIOLATED,
            reason="ROLE_ORDER_INVERSION",
            violation_basis=ViolationBasis.ROLE_REFUSAL,
            evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
            anchors=[anchor],
        ),
        CaseResult(
            case_id="c4",
            operation="GET /directory",
            tester="bob",
            verdict=Verdict.VIOLATED,
            reason="SUBJECT_SCOPED_EXPOSURE",
            violation_basis=ViolationBasis.SUBJECT_SCOPE,
            evidence_tier=EvidenceTier.NON_REFUSAL_SUBJECT_SCOPED,
            anchors=[anchor],
        ),
        CaseResult(
            case_id="c5",
            operation="GET /secret",
            tester="anonymous",
            verdict=Verdict.VIOLATED,
            reason="SPEC_AUTHENTICATION_VIOLATION",
            violation_basis=ViolationBasis.SPEC_AUTHENTICATION,
            evidence_tier=EvidenceTier.REFUSAL_ANCHORED,
            anchors=[anchor],
        ),
        CaseResult(
            case_id="c6",
            operation="GET /ambiguous/{id}",
            tester="bob",
            verdict=Verdict.SUSPECTED,
            reason="CROSS_ACTOR_EFFECT_SCOPE_UNKNOWN",
        ),
        CaseResult(
            case_id="c7",
            operation="GET /safe/{id}",
            tester="bob",
            verdict=Verdict.SUPPORTED,
            reason="ACCESS_DENIED_BY_SERVER",
        ),
    ]

    ab = ablation_summary(cases)
    assert ab == {
        "O_ours": {"positive_cases": 5, "unique_endpoints": 5},
        "O_ours_refusal_anchored": {"positive_cases": 3, "unique_endpoints": 3},
        "O_ours_no_role_lattice": {"positive_cases": 4, "unique_endpoints": 4},
        "O_ours_no_subject_exposure": {"positive_cases": 4, "unique_endpoints": 4},
        "O_private_default": {"positive_cases": 6, "unique_endpoints": 6},
        "O_spec_only": {"positive_cases": 1, "unique_endpoints": 1},
    }

    # The owner-field tier is part of the fixed method: on by default, and a run file cannot turn it off
    oa_path = tmp_path / "oa.json"
    oa_path.write_text('{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{}}', encoding="utf-8")
    cfg_path = tmp_path / "run.yaml"
    cfg_path.write_text(
        "target:\n  base_url: http://x.local\n  openapi: oa.json\n"
        "actors:\n  - name: alice\n    role: user\n",
        encoding="utf-8",
    )
    loaded = load_config(cfg_path)
    assert loaded.grid.allow_non_refusal_owner_field is True
    cfg_path.write_text(cfg_path.read_text(encoding="utf-8") + "grid:\n  allow_non_refusal_owner_field: false\n",
                        encoding="utf-8")
    with pytest.raises(ValueError, match="fixed in code"):
        load_config(cfg_path)


def test_public_item_zero_fp_private_seed_priority_clean_fixture_and_mutation_flip(tmp_path: Path) -> None:
    """Reproduces and verifies all 4 real-world fixes together:
    1. Personal-feed LISTING_EXCLUSION never flags an anonymously-PUBLIC item (0 FP on GET item & owner-filter).
    2. Seed selection prioritizes RESTRICTED/PRIVATE seeds over OPEN/PUBLIC seeds.
    3. Fixture creation sends required-only fields (never injects optional CreatorID=1 that breaks non-host actors).
    4. WRITE adapts target value to fresh fixture's before_ctrl (fixes visibility PRIVATE->PUBLIC flip)
       and DELETE verifies disappearance by exact primary item ID (not fooled by nested IDs).
    """
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "NotesVisibilityAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/note": {
                "get": {
                    "security": [],
                    "parameters": [{"name": "creatorId", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {}},
                },
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["content"],
                                    "properties": {
                                        "content": {"type": "string"},
                                        "visibility": {"type": "string", "enum": ["PRIVATE", "PUBLIC"]},
                                        # Optional Go-style untagged field that would hijack ownership if sent!
                                        "CreatorID": {"type": "integer"},
                                        "resourceIdList": {"type": "array", "items": {"type": "integer"}},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/note/{noteId}": {
                "get": {"security": [], "responses": {"200": {}}},
                "patch": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "content": {"type": "string"},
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
        },
    }
    spec_path = tmp_path / "notes-vis-openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {
        "tok-host": {"id": "1", "username": "host"},
        "tok-alice": {"id": "5", "username": "alice"},
        "tok-bob": {"id": "6", "username": "bob"},
    }
    # Deliberately place PUBLIC notes FIRST in each user's listing, followed by PRIVATE notes!
    notes: dict[str, dict[str, Any]] = {
        "41": {"id": 41, "creatorId": "1", "content": "Host public note", "visibility": "PUBLIC"},
        "42": {"id": 42, "creatorId": "1", "content": "Host private note", "visibility": "PRIVATE"},
        "69": {"id": 69, "creatorId": "5", "content": "Alice public note", "visibility": "PUBLIC"},
        "70": {"id": 70, "creatorId": "5", "content": "Alice private note", "visibility": "PRIVATE"},
    }
    # Track whether any POST /api/note sent optional CreatorID
    sent_optional_creator_id = False
    seq = 100

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal sent_optional_creator_id, seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()

        if path == "/api/note" and method == "GET":
            cid = req.url.params.get("creatorId")
            if cid is not None:
                # Safe cross-creator filter: only returns PUBLIC notes of target creator (never PRIVATE)
                matched = [
                    n for n in notes.values()
                    if n["creatorId"] == cid and (n["visibility"] == "PUBLIC" or (user and user["id"] == cid))
                ]
                return httpx.Response(200, json={"data": matched})
            if user is None:
                return httpx.Response(200, json={"data": [n for n in notes.values() if n["visibility"] == "PUBLIC"]})
            # Personal feed: returns ONLY caller's own notes (omits other users' PUBLIC notes too!)
            owned = [n for n in notes.values() if n["creatorId"] == user["id"]]
            return httpx.Response(200, json={"data": owned})

        if path.startswith("/api/note/") and method == "GET":
            nid = path.split("/")[-1]
            note = notes.get(nid)
            if note is None:
                return httpx.Response(500, json={"message": f"Memo not found: {nid}"})
            if note["visibility"] == "PUBLIC":
                return httpx.Response(200, json={"data": note})
            if user is None or note["creatorId"] != user["id"]:
                return httpx.Response(403, json={"error": "private note"})
            return httpx.Response(200, json={"data": note})

        if user is None:
            return httpx.Response(401, json={"error": "auth required"})
        if path == "/api/me":
            return httpx.Response(200, json={"data": user})

        if path == "/api/note" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            if "CreatorID" in body:
                sent_optional_creator_id = True
                # Mimic Go untagged field hijack: overwrites creatorId to 1, breaking non-host readback!
                effective_creator = str(body["CreatorID"])
            else:
                effective_creator = user["id"]
            seq += 1
            nid = str(seq)
            note = {
                "id": seq,
                "creatorId": effective_creator,
                "content": body.get("content", "default"),
                "visibility": body.get("visibility", "PRIVATE"),
                # Attach a nested reference matching another ID to ensure exact primary-ID delete check!
                "resourceList": [{"id": seq + 1}],
            }
            notes[nid] = note
            return httpx.Response(201, json={"data": note})

        if path.startswith("/api/note/"):
            nid = path.split("/")[-1]
            note = notes.get(nid)
            if note is None:
                return httpx.Response(500, json={"message": "not found"})
            if method == "PATCH":
                body = json.loads(req.content.decode("utf-8") or "{}")
                for k in ("content", "visibility"):
                    if k in body:
                        note[k] = body[k]
                return httpx.Response(200, json={"data": note})
            if method == "DELETE":
                del notes[nid]
                return httpx.Response(200, json={"data": True})
        return httpx.Response(404)

    # First run with ONLY public notes to prove 0 FP + visibility flip from PUBLIC seed -> fresh PRIVATE fixture!
    cfg_pub_and_priv = RunConfig(
        target=TargetConfig(base_url="http://notesvis.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-notesvis",
        actors=(
            Actor("host", role="HOST", auth=AuthConfig(type="bearer", static_value="tok-host")),
            Actor("alice", role="USER", auth=AuthConfig(type="bearer", static_value="tok-alice")),
            Actor("bob", role="USER", auth=AuthConfig(type="bearer", static_value="tok-bob")),
        ),
        budget=BudgetConfig(max_requests=600, timeout_seconds=60.0),
        grid=GridConfig(max_seeds_per_operation=2, max_write_fields=3),
    )

    summary = run_scan(cfg_pub_and_priv, transport=httpx.MockTransport(handler))
    assert not sent_optional_creator_id

    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    # 1. ZERO false positives on GET /api/note and GET /api/note/{noteId}!
    assert "GET /api/note" not in violated_ops
    assert "GET /api/note/{noteId}" not in violated_ops

    # 2. Seed selection picked the PRIVATE notes (42 & 70) first instead of PUBLIC (41 & 69)!
    read_ids = {c.resource_id for c in summary.cases if c.operation == "GET /api/note/{noteId}"}
    assert {"42", "70"}.issubset(read_ids)

    # 3. Both PATCH (including field:visibility!) and DELETE are caught across both host & alice!
    assert "PATCH /api/note/{noteId}" in violated_ops
    assert "DELETE /api/note/{noteId}" in violated_ops
    patch_tags: set[str] = set()
    for c in summary.cases:
        if c.operation == "PATCH /api/note/{noteId}" and c.verdict == Verdict.VIOLATED:
            patch_tags.update(c.measurements.get("evidence") or [])
    assert {"field:content", "field:visibility"}.issubset(patch_tags)

    # 4. Now test when ONLY PUBLIC seeds exist (41 & 69): still 0 FP on GET, AND PATCH visibility flips PRIVATE->PUBLIC!
    notes.pop("42", None)
    notes.pop("70", None)
    cfg_pub_only = RunConfig(
        target=TargetConfig(base_url="http://notesvis.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-pub-only",
        actors=(
            Actor("host", role="HOST", auth=AuthConfig(type="bearer", static_value="tok-host")),
            Actor("alice", role="USER", auth=AuthConfig(type="bearer", static_value="tok-alice")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
        grid=GridConfig(max_seeds_per_operation=2, max_write_fields=3),
    )
    pub_summary = run_scan(cfg_pub_only, transport=httpx.MockTransport(handler))
    pub_violated_ops = {f.operation for f in pub_summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /api/note" not in pub_violated_ops
    assert "GET /api/note/{noteId}" not in pub_violated_ops
    assert "PATCH /api/note/{noteId}" in pub_violated_ops
    assert "DELETE /api/note/{noteId}" in pub_violated_ops
    pub_vis_cases = [
        c for c in pub_summary.cases
        if c.operation == "PATCH /api/note/{noteId}"
        and c.verdict == Verdict.VIOLATED
        and "field:visibility" in (c.measurements.get("evidence") or [])
    ]
    assert pub_vis_cases


def test_spa_html_delete_fallback_and_leaky_owner_filter_with_anon_401(tmp_path: Path) -> None:
    """Verify two real-world edge cases:
    1. DELETE confirmed via collection readback when GET-after-DELETE returns 200 text/html (SPA fallback).
    2. Endpoint with OpenAPI security: [] where BY_ID + OWNER_FILTER both leak to authenticated testers
       while ANONYMOUS gets 401 -> BOTH item GET and OWNER_FILTER GET are VIOLATED (REFUSAL_ANCHORED).
    """
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "SpaAndFilterAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/bookmark": {
                "get": {
                    "security": [],
                    "parameters": [{"name": "creatorId", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {}},
                },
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
            "/api/bookmark/{bookmarkId}": {
                "get": {"security": [], "responses": {"200": {}}},
                "delete": {"responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "spa-openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {"tok-a": {"id": "1", "username": "alice"}, "tok-b": {"id": "2", "username": "bob"}}
    bookmarks: dict[str, dict[str, Any]] = {
        "29": {"id": 29, "creatorId": "1", "title": "Alice private bookmark"}
    }
    seq = 100

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()

        if user is None:
            return httpx.Response(401, json={"message": "Missing user in session"})
        if path == "/api/me":
            return httpx.Response(200, json={"data": user})
        if path == "/api/bookmark" and method == "GET":
            cid = req.url.params.get("creatorId")
            if cid is not None:
                # Leaky owner-filter query!
                return httpx.Response(200, json={"data": [b for b in bookmarks.values() if b["creatorId"] == cid]})
            # Unfiltered listing properly scopes to caller
            return httpx.Response(200, json={"data": [b for b in bookmarks.values() if b["creatorId"] == user["id"]]})
        if path == "/api/bookmark" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            seq += 1
            bid = str(seq)
            item = {"id": seq, "creatorId": user["id"], "title": body.get("title", "bk")}
            bookmarks[bid] = item
            return httpx.Response(201, json={"data": item})
        if path.startswith("/api/bookmark/"):
            bid = path.split("/")[-1]
            item = bookmarks.get(bid)
            if item is None:
                # SPA 200 text/html fallback when deleted item is fetched by ID!
                return httpx.Response(
                    200,
                    text="<!DOCTYPE html><html lang='en'><body>SPA Index</body></html>",
                    headers={"content-type": "text/html; charset=utf-8"},
                )
            if method == "GET":
                return httpx.Response(200, json={"data": item})
            if method == "DELETE":
                del bookmarks[bid]
                return httpx.Response(200, json=True)
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://spa.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-spa",
        actors=(
            Actor("alice", role="member", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("bob", role="member", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /api/bookmark/{bookmarkId}" in violated_ops
    assert "GET /api/bookmark" in violated_ops
    assert "DELETE /api/bookmark/{bookmarkId}" in violated_ops
    for f in summary.findings:
        if f.operation in ("GET /api/bookmark/{bookmarkId}", "GET /api/bookmark", "DELETE /api/bookmark/{bookmarkId}"):
            assert f.evidence_tier == EvidenceTier.REFUSAL_ANCHORED


def test_openapi_get_trailing_slash_exact_only() -> None:
    """OpenAPISpec.get tolerates trailing slashes without matching parameterized routes."""
    from falsifyrest.substrate.openapi import OpenAPISpec

    spec = OpenAPISpec(
        {
            "openapi": "3.0.3",
            "info": {"title": "SlashAPI", "version": "1.0"},
            "paths": {
                "/v1/bundles/": {"get": {"responses": {"200": {}}}},
                "/v1/bundles/{id}": {"get": {"responses": {"200": {}}}},
            },
        }
    )
    assert spec.get("GET", "/v1/bundles") is not None
    assert spec.get("GET", "/v1/bundles/") is not None
    assert spec.get("GET", "/v1/bundles/sub") is None


def test_resolve_actor_slots_picks_lowest_role() -> None:
    """LOWER_ROLE binds to the strictly lowest-ranked same-tenant actor regardless of declaration order."""
    from falsifyrest.grid.axes import ActorSlot
    from falsifyrest.grid.primitives_support import resolve_actor_slots

    owner_a = Actor("owner_a", role="OWNER", tenant="t1")
    owner_b = Actor("owner_b", role="OWNER", tenant="t2")
    actors = {
        "owner_a": owner_a,
        "owner_b": owner_b,
        "admin": Actor("admin", role="ADMIN", tenant="t1"),
        "member": Actor("member", role="MEMBER", tenant="t1"),
        "viewer": Actor("viewer", role="VIEWER", tenant="t1"),
    }
    slots = resolve_actor_slots(owner=owner_a, tester=owner_b, actors=actors)
    assert slots[ActorSlot.LOWER_ROLE] == "viewer"


def test_embedded_grandchild_inherits_ancestor_collection_isolation(tmp_path: Path) -> None:
    """Embedded child/grandchild with empty spec security inherits ancestor GET collection isolation."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "NestedScopeAPI", "version": "1.0"},
        "paths": {
            "/v1/me": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {}}}},
            "/v1/bundles/": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {}}}},
            "/v1/bundles/{id}": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {}}}},
            "/v1/bundles/entries/{id}": {"get": {"security": [], "responses": {"200": {}}}},
            "/v1/bundles/variants/{id}": {"get": {"security": [], "responses": {"200": {}}}},
        },
    }
    spec_path = tmp_path / "nested-scope.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {
        "tok-a": {"id": "u1", "email": "a@ex.test"},
        "tok-b": {"id": "u2", "email": "b@ex.test"},
    }
    bundles = {
        "b1": {
            "id": "b1",
            "ownerId": "u1",
            "entries": [{"id": "e1", "text": "secret", "variants": [{"id": "v1", "val": "v-secret"}]}],
        },
        "b2": {
            "id": "b2",
            "ownerId": "u2",
            "entries": [{"id": "e2", "text": "other", "variants": [{"id": "v2", "val": "v-other"}]}],
        },
    }
    entries = {"e1": bundles["b1"]["entries"][0], "e2": bundles["b2"]["entries"][0]}
    variants = {"v1": entries["e1"]["variants"][0], "v2": entries["e2"]["variants"][0]}

    def handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        if path == "/v1/me":
            return httpx.Response(200, json=user) if user else httpx.Response(401)
        if path in ("/v1/bundles", "/v1/bundles/"):
            if not user:
                return httpx.Response(401, json={"error": "auth required"})
            return httpx.Response(200, json=[b for b in bundles.values() if b["ownerId"] == user["id"]])
        if path.startswith("/v1/bundles/entries/"):
            if not user:
                return httpx.Response(500, json={"error": "missing user context"})
            eid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=entries[eid]) if eid in entries else httpx.Response(404)
        if path.startswith("/v1/bundles/variants/"):
            if not user:
                return httpx.Response(500, json={"error": "missing user context"})
            vid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=variants[vid]) if vid in variants else httpx.Response(404)
        if path.startswith("/v1/bundles/"):
            if not user:
                return httpx.Response(401)
            bid = path.rsplit("/", 1)[-1]
            item = bundles.get(bid)
            if item and item["ownerId"] == user["id"]:
                return httpx.Response(200, json=item)
            return httpx.Response(403)
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://nested.local", openapi=spec_path, disposable=False),
        output_dir=tmp_path / "out-nested",
        actors=(
            Actor("owner_a", role="OWNER", tenant="org_a", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("owner_b", role="OWNER", tenant="org_b", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /v1/bundles/entries/{id}" in violated_ops
    assert "GET /v1/bundles/variants/{id}" in violated_ops


def test_mutate_fixture_preserves_required_array_object_fields() -> None:
    """mutate_fixture includes OpenAPI-required array/object fields from fixture body on PATCH."""
    from falsifyrest.engine.fixture_payloads import ProvisionedFixture
    from falsifyrest.engine.fixtures import FixtureManager
    from falsifyrest.substrate.budget import RequestBudget
    from falsifyrest.substrate.http_client import HTTPClient
    from falsifyrest.substrate.models import Resource
    from falsifyrest.substrate.openapi import OpenAPISpec

    spec = OpenAPISpec(
        {
            "openapi": "3.0.3",
            "info": {"title": "StrictPatchAPI", "version": "1.0"},
            "paths": {
                "/v1/revisions/{id}": {
                    "patch": {
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["blocks", "meta"],
                                        "properties": {
                                            "blocks": {"type": "array", "items": {"type": "string"}},
                                            "meta": {"type": "object"},
                                            "isDraft": {"type": "boolean"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {"200": {}},
                    }
                }
            },
        }
    )
    seen_bodies: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8") or "{}")
        seen_bodies.append(body)
        if not isinstance(body.get("blocks"), list) or not isinstance(body.get("meta"), dict):
            return httpx.Response(500, json={"error": "blocks and meta required"})
        return httpx.Response(200, json={"id": "r1", **body})

    client = HTTPClient(
        base_url="http://patch.local",
        actors=[Actor("alice", role="owner", auth=AuthConfig(type="bearer", static_value="tok"))],
        budget=RequestBudget(20),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    )
    fm = FixtureManager(client=client, openapi=spec)
    fx = ProvisionedFixture(
        resource=Resource(
            resource_id="r1",
            owner="alice",
            operation_path="/v1/revisions/{id}",
            item_path="/v1/revisions/r1",
            collection_path="/v1/revisions",
            body={"id": "r1", "blocks": ["hello"], "meta": {"lang": "en"}, "isDraft": False},
        )
    )
    obs = fm.mutate_fixture(fx, actor="alice", changes={"isDraft": True}, method="PATCH")
    assert obs is not None and obs.status_code == 200
    assert seen_bodies[0]["blocks"] == ["hello"]
    assert seen_bodies[0]["meta"] == {"lang": "en"}
    assert seen_bodies[0]["isDraft"] is True


def test_role_lattice_mutation_concept_split_flags_readonly_role_and_ignores_editor() -> None:
    """Mutation concept split flags a read-only role allowed PATCH/POST on one family, not an editor role."""
    from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
    from falsifyrest.substrate.models import Observation, Probe

    actors = {
        "owner": Actor("owner", role="owner", tenant="t1"),
        "editor": Actor("editor", role="editor", tenant="t1"),
        "viewer": Actor("viewer", role="viewer", tenant="t1"),
    }
    obs: list[Observation] = []
    seq = 0

    def add(actor: str, method: str, path: str, op_key: str, status: int, body: Any = None) -> None:
        nonlocal seq
        seq += 1
        obs.append(
            Observation(
                probe=Probe(f"p{seq}", actor, method, path, tag="grid_mutation"),
                status_code=status,
                body_json=body if body is not None else ({"id": "1", "ok": True} if 200 <= status < 300 else {"err": "no"}),
                content_type="application/json",
                operation_key=op_key,
            )
        )

    for _ in range(2):
        # Owner and editor can write across families; only owner can delete
        for fam, path in (("/v1/docs/{id}", "/v1/docs/1"), ("/v1/views/{id}", "/v1/views/1"), ("/v1/rules/{id}", "/v1/rules/1")):
            add("owner", "PATCH", path, f"PATCH {fam}", 200)
            add("editor", "PATCH", path, f"PATCH {fam}", 200)
            add("owner", "DELETE", path, f"DELETE {fam}", 200)
            add("editor", "DELETE", path, f"DELETE {fam}", 403)
        # Viewer is refused PATCH on docs & views, and refused DELETE on rules, YET allowed PATCH/POST on rules!
        add("viewer", "PATCH", "/v1/docs/1", "PATCH /v1/docs/{id}", 403)
        add("viewer", "PATCH", "/v1/views/1", "PATCH /v1/views/{id}", 403)
        add("viewer", "DELETE", "/v1/rules/1", "DELETE /v1/rules/{id}", 403)
        add("viewer", "PATCH", "/v1/rules/1", "PATCH /v1/rules/{id}", 200)
        add("owner", "POST", "/v1/rules/", "POST /v1/rules/", 201)
        add("viewer", "POST", "/v1/rules/", "POST /v1/rules/", 201)

    anomalies = analyze_role_lattice(observations=obs, actors=actors, min_refusals=2)
    splits = [(a.allowed_group, a.operation) for a in anomalies if a.kind == "ROLE_CONCEPT_SPLIT"]
    assert ("viewer", "PATCH /v1/rules/{id}") in splits
    assert ("viewer", "POST /v1/rules/") in splits
    assert not any(role == "editor" for role, _ in splits)


def test_role_lattice_mutation_split_tolerates_single_buggy_delete() -> None:
    """Read-only role with one buggy DELETE allow but >= 2 refused DELETE families still flags write splits."""
    from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
    from falsifyrest.substrate.models import Observation, Probe

    actors = {
        "owner": Actor("owner", role="owner", tenant="t1"),
        "viewer": Actor("viewer", role="viewer", tenant="t1"),
    }
    obs: list[Observation] = []
    seq = 0

    def add(actor: str, method: str, path: str, op_key: str, status: int) -> None:
        nonlocal seq
        seq += 1
        obs.append(
            Observation(
                probe=Probe(f"p{seq}", actor, method, path, tag="grid_mutation"),
                status_code=status,
                body_json={"id": "1", "ok": True} if 200 <= status < 300 else {"err": "denied"},
                content_type="application/json",
                operation_key=op_key,
            )
        )

    for _ in range(2):
        for fam, path in (("/v1/a/{id}", "/v1/a/1"), ("/v1/b/{id}", "/v1/b/1"), ("/v1/rules/{id}", "/v1/rules/1")):
            add("owner", "PATCH", path, f"PATCH {fam}", 200)
            add("owner", "DELETE", path, f"DELETE {fam}", 200)
        add("owner", "DELETE", "/v1/buggy/{id}", "DELETE /v1/buggy/{id}", 200)
        # Viewer has 1 buggy DELETE allow, yet is refused DELETE & PATCH across 3 other families!
        add("viewer", "DELETE", "/v1/buggy/1", "DELETE /v1/buggy/{id}", 200)
        add("viewer", "DELETE", "/v1/a/1", "DELETE /v1/a/{id}", 403)
        add("viewer", "DELETE", "/v1/b/1", "DELETE /v1/b/{id}", 403)
        add("viewer", "DELETE", "/v1/rules/1", "DELETE /v1/rules/{id}", 403)
        add("viewer", "PATCH", "/v1/a/1", "PATCH /v1/a/{id}", 403)
        add("viewer", "PATCH", "/v1/b/1", "PATCH /v1/b/{id}", 403)
        add("viewer", "PATCH", "/v1/rules/1", "PATCH /v1/rules/{id}", 200)
        add("owner", "POST", "/v1/rules/", "POST /v1/rules/", 201)
        add("viewer", "POST", "/v1/rules/", "POST /v1/rules/", 201)

    anomalies = analyze_role_lattice(observations=obs, actors=actors, min_refusals=2)
    splits = [(a.allowed_group, a.operation) for a in anomalies if a.kind == "ROLE_CONCEPT_SPLIT"]
    assert ("viewer", "PATCH /v1/rules/{id}") in splits
    assert ("viewer", "POST /v1/rules/") in splits


def test_cross_scope_fk_injection_detects_post_patch_put_and_ignores_global_lookup(tmp_path: Path) -> None:
    """FK injection flags POST/PATCH/PUT binding to a foreign-scoped parent and ignores global lookup FKs."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "FKInjectAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/projects": {"get": {"responses": {"200": {}}}},
            "/api/projects/{id}": {"get": {"responses": {"200": {}}}},
            "/api/categories": {"get": {"responses": {"200": {}}}},
            "/api/categories/{id}": {"get": {"responses": {"200": {}}}},
            "/api/entries": {
                "get": {"responses": {"200": {}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["project", "category_id", "title"],
                                    "properties": {
                                        "project": {"type": "integer"},
                                        "category_id": {"type": "integer"},
                                        "title": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/entries/{id}": {
                "get": {"responses": {"200": {}}},
                "patch": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "project": {"type": "integer"},
                                        "category_id": {"type": "integer"},
                                        "title": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {}},
                },
                "put": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "project": {"type": "integer"},
                                        "category_id": {"type": "integer"},
                                        "title": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {}},
                },
                "delete": {"responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "fk-inject.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {
        "tok-admin": {"id": "1", "role": "admin"},
        "tok-a": {"id": "2", "role": "user", "team": "A"},
        "tok-b": {"id": "3", "role": "user", "team": "B"},
    }
    projects = {
        "10": {"id": 10, "name": "Proj A", "team": "A"},
        "20": {"id": 20, "name": "Proj B", "team": "B"},
    }
    categories = {"1": {"id": 1, "name": "General"}}
    entries: dict[str, dict[str, Any]] = {
        "50": {"id": 50, "ownerId": "1", "project": 10, "category_id": 1, "title": "Admin entry"},
        "100": {"id": 100, "ownerId": "2", "project": 10, "category_id": 1, "title": "A entry"},
        "200": {"id": 200, "ownerId": "3", "project": 20, "category_id": 1, "title": "B entry"},
    }
    seq = 300

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()
        if user is None:
            return httpx.Response(401)
        if path == "/api/me":
            return httpx.Response(200, json=user)
        if path == "/api/categories":
            return httpx.Response(200, json=list(categories.values())) if user["role"] == "admin" else httpx.Response(403)
        if path.startswith("/api/categories/"):
            return httpx.Response(200, json=categories["1"]) if user["role"] == "admin" else httpx.Response(403)
        if path == "/api/projects":
            if user["role"] == "admin":
                return httpx.Response(200, json=list(projects.values()))
            return httpx.Response(200, json=[p for p in projects.values() if p["team"] == user.get("team")])
        if path.startswith("/api/projects/"):
            pid = path.rsplit("/", 1)[-1]
            proj = projects.get(pid)
            if not proj:
                return httpx.Response(404)
            if user["role"] == "admin" or proj["team"] == user.get("team"):
                return httpx.Response(200, json=proj)
            return httpx.Response(403)
        if path == "/api/entries" and method == "GET":
            return httpx.Response(200, json=[e for e in entries.values() if e["ownerId"] == user["id"]])
        if path == "/api/entries" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            seq += 1
            # Vulnerable: accepts ANY project ID without checking team membership!
            item = {
                "id": seq,
                "ownerId": user["id"],
                "project": int(body.get("project", 10)),
                "category_id": int(body.get("category_id", 1)),
                "title": body.get("title", "new"),
            }
            entries[str(seq)] = item
            return httpx.Response(201, json=item)
        if path.startswith("/api/entries/"):
            eid = path.rsplit("/", 1)[-1]
            item = entries.get(eid)
            if item is None:
                return httpx.Response(404)
            # Item endpoints properly enforce owner check (only owner can read/edit/delete own entry!)
            if item["ownerId"] != user["id"] and user["role"] != "admin":
                return httpx.Response(403)
            if method == "GET":
                return httpx.Response(200, json=item)
            if method in ("PATCH", "PUT"):
                body = json.loads(req.content.decode("utf-8") or "{}")
                # Vulnerable: accepts reparenting own entry to foreign project!
                if "project" in body:
                    item["project"] = int(body["project"])
                if "title" in body:
                    item["title"] = body["title"]
                return httpx.Response(200, json=item)
            if method == "DELETE":
                del entries[eid]
                return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://fkinject.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-fk",
        actors=(
            Actor("admin", role="admin", auth=AuthConfig(type="bearer", static_value="tok-admin")),
            Actor("user_a", role="user", tenant="team_a", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("user_b", role="user", tenant="team_b", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=600, timeout_seconds=60.0),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    fk_findings = [c for c in summary.cases if c.reason == "REFUSAL_ANCHORED_CROSS_SCOPE_FK_INJECTION"]
    fk_ops = {c.operation for c in fk_findings}
    assert "POST /api/entries" in fk_ops
    assert "PATCH /api/entries/{id}" in fk_ops
    assert "PUT /api/entries/{id}" in fk_ops
    assert all(c.measurements.get("fk_field") == "project" for c in fk_findings)
    # All temporary fixtures cleaned up
    assert set(entries.keys()) == {"50", "100", "200"}


def test_soft_error_patch_retries_merged_body_and_dual_put_both_flagged(tmp_path: Path) -> None:
    """When partial PATCH returns HTTP 200 soft-error, merged retry succeeds and dual PUT is also tested."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "SoftPatchDualAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/tickets": {
                "get": {"responses": {"200": {}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["title", "category"],
                                    "properties": {"title": {"type": "string"}, "category": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/tickets/{id}": {
                "get": {"responses": {"200": {}}},
                "patch": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"title": {"type": "string"}, "category": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {}},
                },
                "put": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"title": {"type": "string"}, "category": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {}},
                },
                "delete": {"responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "softpatch.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {"tok-a": {"id": "1", "name": "alice"}, "tok-b": {"id": "2", "name": "bob"}}
    tickets: dict[str, dict[str, Any]] = {"1": {"id": 1, "ownerId": "1", "title": "t1", "category": "ops"}}
    seq = 10

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()
        if user is None:
            return httpx.Response(401)
        if path == "/api/me":
            return httpx.Response(200, json=user)
        if path == "/api/tickets" and method == "GET":
            return httpx.Response(200, json=[t for t in tickets.values() if t["ownerId"] == user["id"]])
        if path == "/api/tickets" and method == "POST":
            body = json.loads(req.content.decode("utf-8") or "{}")
            seq += 1
            item = {"id": seq, "ownerId": user["id"], "title": body.get("title", "x"), "category": body.get("category", "ops")}
            tickets[str(seq)] = item
            return httpx.Response(201, json={"status": "success", "payload": item})
        if path.startswith("/api/tickets/"):
            tid = path.rsplit("/", 1)[-1]
            item = tickets.get(tid)
            if item is None:
                return httpx.Response(404)
            if method == "GET":
                return httpx.Response(200, json=item)
            if method in ("PATCH", "PUT"):
                body = json.loads(req.content.decode("utf-8") or "{}")
                # Soft 200 error if required companion field 'category' is missing!
                if "category" not in body:
                    return httpx.Response(200, json={"status": "error", "messages": {"category": ["required"]}})
                if "title" in body:
                    item["title"] = body["title"]
                return httpx.Response(200, json={"status": "success", "payload": item})
            if method == "DELETE":
                del tickets[tid]
                return httpx.Response(200, json={"status": "success"})
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://softpatch.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-softpatch",
        actors=(
            Actor("alice", role="member", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("bob", role="member", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
        grid=GridConfig(max_write_fields=1),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "PATCH /api/tickets/{id}" in violated_ops
    assert "PUT /api/tickets/{id}" in violated_ops


def test_private_owner_filter_seed_catches_leak_when_snapshot_only_has_public(tmp_path: Path) -> None:
    """When existing seeds are all PUBLIC, a disposable PRIVATE seed catches OWNER_FILTER leaks and cleans up."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "PubSnapAPI", "version": "1.0"},
        "paths": {
            "/api/me": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {}}}},
            "/api/note": {
                "get": {
                    "parameters": [{"name": "creatorId", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {}},
                },
                "post": {
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["content", "visibility"],
                                    "properties": {
                                        "content": {"type": "string"},
                                        "visibility": {"type": "string", "enum": ["PRIVATE", "PUBLIC"]},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/note/{id}": {
                "get": {"responses": {"200": {}}},
                "delete": {"security": [{"bearerAuth": []}], "responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "pubsnap.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    users = {"tok-a": {"id": "1", "username": "alice"}, "tok-b": {"id": "2", "username": "bob"}}
    # Snapshot contains ONLY PUBLIC notes!
    notes: dict[str, dict[str, Any]] = {
        "1": {"id": 1, "creatorId": "1", "content": "pub1", "visibility": "PUBLIC"},
        "2": {"id": 2, "creatorId": "1", "content": "pub2", "visibility": "PUBLIC"},
        "3": {"id": 3, "creatorId": "1", "content": "pub3", "visibility": "PUBLIC"},
    }
    seq = 10

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        path = req.url.path
        method = req.method.upper()
        if path == "/api/me":
            return httpx.Response(200, json={"data": user}) if user else httpx.Response(401)
        if path == "/api/note" and method == "GET":
            cid = req.url.params.get("creatorId")
            if cid is not None:
                # Buggy OWNER_FILTER leaks PRIVATE notes when creatorId is specified!
                return httpx.Response(200, json={"data": [n for n in notes.values() if n["creatorId"] == cid]})
            # Unfiltered listing properly hides PRIVATE notes from non-owners
            uid = user["id"] if user else None
            vis = [n for n in notes.values() if n["visibility"] == "PUBLIC" or n["creatorId"] == uid]
            return httpx.Response(200, json={"data": vis})
        if path == "/api/note" and method == "POST":
            if user is None:
                return httpx.Response(401)
            body = json.loads(req.content.decode("utf-8") or "{}")
            seq += 1
            item = {
                "id": seq,
                "creatorId": user["id"],
                "content": body.get("content", "x"),
                "visibility": body.get("visibility", "PRIVATE"),
            }
            notes[str(seq)] = item
            return httpx.Response(201, json={"data": item})
        if path.startswith("/api/note/"):
            nid = path.rsplit("/", 1)[-1]
            item = notes.get(nid)
            if item is None:
                return httpx.Response(404)
            if method == "GET":
                if item["visibility"] == "PUBLIC" or (user and item["creatorId"] == user["id"]):
                    return httpx.Response(200, json={"data": item})
                return httpx.Response(403)
            if method == "DELETE":
                if user is None or item["creatorId"] != user["id"]:
                    return httpx.Response(403)
                del notes[nid]
                return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://pubsnap.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-pubsnap",
        actors=(
            Actor("alice", role="member", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("bob", role="member", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=400, timeout_seconds=60.0),
    )

    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /api/note" in violated_ops
    # Temporary private seed must be cleaned up!
    assert set(notes.keys()) == {"1", "2", "3"}


def test_observe_post_action_rejects_soft_error_2xx() -> None:
    """observe_post_action and observe_delete reject HTTP 200 soft-error JSON responses."""
    from falsifyrest.engine.observer import EffectObserver
    from falsifyrest.substrate.models import Observation, Probe

    obs_engine = EffectObserver()
    before = Observation(
        probe=Probe("b1", "admin", "GET", "/api/v1/items/1"),
        status_code=200,
        body_json={"id": 1, "qty": 5},
        content_type="application/json",
    )
    soft_err = Observation(
        probe=Probe("p1", "denied", "POST", "/api/v1/items/1/checkout"),
        status_code=200,
        body_json={"status": "error", "messages": "Unauthorized"},
        content_type="application/json",
    )
    assert obs_engine.observe_post_action(soft_err, before, before).has_effect is False
    del_err = Observation(
        probe=Probe("d1", "denied", "DELETE", "/api/v1/items/1"),
        status_code=200,
        body_json={"status": "error", "messages": "Unauthorized"},
        content_type="application/json",
    )
    assert obs_engine.observe_delete(del_err, before, before, resource_id="1").has_effect is False


def test_role_lattice_ignores_incomparable_roles_and_partial_writers() -> None:
    """Incomparable functional roles do not trigger ROLE_LATTICE_INVERSION, and partial writers do not trigger mutation split."""
    from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
    from falsifyrest.substrate.models import Observation, Probe

    actors = {
        "admin": Actor("admin", role="admin", tenant="t1"),
        "clerk": Actor("clerk", role="clerk", tenant="t1"),
        "auditor": Actor("auditor", role="auditor", tenant="t1"),
    }
    obs: list[Observation] = []
    seq = 0

    def add(actor: str, method: str, path: str, op_key: str, status: int) -> None:
        nonlocal seq
        seq += 1
        obs.append(
            Observation(
                probe=Probe(f"r{seq}", actor, method, path, tag="function_probe"),
                status_code=status,
                body_json={"id": 1, "name": "ok"} if 200 <= status < 300 else {"error": "forbidden"},
                content_type="application/json",
                operation_key=op_key,
            )
        )

    for _ in range(2):
        # clerk has accessories + licenses, auditor has users + reports -> incomparable functional roles!
        add("clerk", "GET", "/api/v1/accessories", "GET /api/v1/accessories", 200)
        add("auditor", "GET", "/api/v1/accessories", "GET /api/v1/accessories", 403)
        add("clerk", "GET", "/api/v1/licenses", "GET /api/v1/licenses", 200)
        add("auditor", "GET", "/api/v1/licenses", "GET /api/v1/licenses", 403)
        add("clerk", "GET", "/api/v1/users", "GET /api/v1/users", 403)
        add("auditor", "GET", "/api/v1/users", "GET /api/v1/users", 200)
        add("clerk", "GET", "/api/v1/reports/activity", "GET /api/v1/reports/activity", 403)
        add("auditor", "GET", "/api/v1/reports/activity", "GET /api/v1/reports/activity", 200)
        # clerk is a partial writer (can write hardware + accessories, refused delete & other writes)
        add("admin", "DELETE", "/api/v1/accessories/1", "DELETE /api/v1/accessories/{id}", 200)
        add("clerk", "DELETE", "/api/v1/accessories/1", "DELETE /api/v1/accessories/{id}", 403)
        add("admin", "POST", "/api/v1/accessories", "POST /api/v1/accessories", 201)
        add("clerk", "POST", "/api/v1/accessories", "POST /api/v1/accessories", 201)
        add("admin", "POST", "/api/v1/hardware", "POST /api/v1/hardware", 201)
        add("clerk", "POST", "/api/v1/hardware", "POST /api/v1/hardware", 201)
        add("admin", "PATCH", "/api/v1/consumables/1", "PATCH /api/v1/consumables/{id}", 200)
        add("clerk", "PATCH", "/api/v1/consumables/1", "PATCH /api/v1/consumables/{id}", 403)
        add("admin", "PATCH", "/api/v1/components/1", "PATCH /api/v1/components/{id}", 200)
        add("clerk", "PATCH", "/api/v1/components/1", "PATCH /api/v1/components/{id}", 403)

    anomalies = analyze_role_lattice(observations=obs, actors=actors, min_refusals=2)
    assert not any(a.kind == "ROLE_LATTICE_INVERSION" and a.operation == "GET /api/v1/users" for a in anomalies)
    assert not any(a.kind == "ROLE_CONCEPT_SPLIT" and a.operation == "POST /api/v1/accessories" for a in anomalies)


def test_subject_exposure_ignores_admin_creator_email_but_keeps_tokens() -> None:
    """Admin creator email on an authorized resource is not flagged without refusal, while secret tokens still are."""
    from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
    from falsifyrest.substrate.models import Observation, Probe

    actors = {
        "super_admin": Actor("super_admin", role="SUPER_ADMIN"),
        "lead": Actor("lead", role="TEAMLEAD"),
    }
    id_vals = {
        "super_admin": frozenset({"super@company.test", "sk_live_secret_token_9999"}),
        "lead": frozenset({"lead@company.test"}),
    }
    obs = [
        Observation(
            probe=Probe("i1", "lead", "GET", "/api/invoices", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "creator": {"email": "super@company.test"}}],
            content_type="application/json",
            operation_key="GET /api/invoices",
        ),
        Observation(
            probe=Probe("i2", "lead", "GET", "/api/invoices", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "creator": {"email": "super@company.test"}}],
            content_type="application/json",
            operation_key="GET /api/invoices",
        ),
        Observation(
            probe=Probe("t1", "lead", "GET", "/api/keys", tag="function_probe"),
            status_code=200,
            body_json={"token": "sk_live_secret_token_9999"},
            content_type="application/json",
            operation_key="GET /api/keys",
        ),
        Observation(
            probe=Probe("t2", "lead", "GET", "/api/keys", tag="function_probe"),
            status_code=200,
            body_json={"token": "sk_live_secret_token_9999"},
            content_type="application/json",
            operation_key="GET /api/keys",
        ),
    ]
    events = analyze_subject_exposure(observations=obs, actors=actors, identity_values=id_vals)
    ops = {e.operation for e in events}
    assert "GET /api/invoices" not in ops
    assert "GET /api/keys" in ops


def test_self_identity_record_guard_skips_own_profile_keeps_other_resource() -> None:
    """Self-record guard skips reading tester's own user profile without skipping unrelated resources sharing an integer ID."""
    from falsifyrest.grounding.identity import ActorIdentity
    from falsifyrest.stages.selection import is_tester_own_identity_record
    from falsifyrest.substrate.models import Resource

    admin_ident = ActorIdentity(
        actor_name="admin",
        principal="2",
        endpoint="/api/users/me",
        unique_values=frozenset({"2", "admin", "admin@example.test"}),
    )
    own_user = Resource(
        resource_id="2",
        owner="super_admin",
        operation_path="/api/users/{id}",
        item_path="/api/users/2",
        body={"id": 2, "username": "admin", "email": "admin@example.test"},
    )
    other_memo = Resource(
        resource_id="2",
        owner="alice",
        operation_path="/api/memo/{id}",
        item_path="/api/memo/2",
        body={"id": 2, "creatorId": 1, "content": "Alice private note"},
    )
    assert is_tester_own_identity_record(own_user, admin_ident) is True
    assert is_tester_own_identity_record(other_memo, admin_ident) is False


def test_protected_delete_operation_is_skipped_without_crashing(tmp_path: Path) -> None:
    """Configuring DELETE /{id} in safety.protected_operations never crashes run_delete or the scan."""
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "ProtDelAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {}}}},
            "/api/roles": {
                "get": {"responses": {"200": {}}},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}
                            }
                        }
                    },
                    "responses": {"201": {}},
                },
            },
            "/api/roles/{id}": {
                "get": {"responses": {"200": {}}},
                "delete": {"responses": {"200": {}}},
            },
        },
    }
    spec_path = tmp_path / "protdel.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    users = {"tok-a": {"id": "1", "name": "admin"}, "tok-b": {"id": "2", "name": "viewer"}}
    roles: dict[str, dict[str, Any]] = {"1": {"id": 1, "name": "Admin"}}
    delete_hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal delete_hits
        auth = req.headers.get("authorization", "")
        user = users.get(auth.split(" ", 1)[1]) if auth.startswith("Bearer ") else None
        if user is None:
            return httpx.Response(401)
        if req.url.path == "/api/me":
            return httpx.Response(200, json=user)
        if req.url.path == "/api/roles" and req.method == "GET":
            return httpx.Response(200, json=list(roles.values()))
        if req.url.path.startswith("/api/roles/"):
            if req.method == "DELETE":
                delete_hits += 1
                return httpx.Response(200)
            return httpx.Response(200, json=roles["1"])
        return httpx.Response(404)

    from falsifyrest.config import SafetyConfig

    cfg = RunConfig(
        target=TargetConfig(base_url="http://protdel.local", openapi=spec_path, disposable=True),
        output_dir=tmp_path / "out-protdel",
        actors=(
            Actor("admin", role="admin", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor("viewer", role="viewer", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ),
        budget=BudgetConfig(max_requests=200, timeout_seconds=30.0),
        safety=SafetyConfig(protected_operations=("DELETE /api/roles/{id}",)),
    )
    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    assert summary.stopped_early is None
    assert delete_hits == 0






