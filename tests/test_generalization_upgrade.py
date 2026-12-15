"""Offline tests for the 5-block generalization upgrade (zero hardcoding, 39-file architecture)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import BudgetConfig, GridConfig, LLMConfig, RunConfig, TargetConfig
from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.grid.axes import Action
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.llm_proposer import LLMProposer, build_structural_graph
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.pipeline import run_scan
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Actor,
    AuthConfig,
    EvidenceTier,
    Observation,
    Probe,
    Resource,
    ScopeEvidenceSource,
    Verdict,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import adjudicate_grid_evidence, adjudicate_role_anomaly


def test_normalize_stem_and_seed_pool_index() -> None:
    assert normalize_stem("/v1/projects/") == "project"
    assert normalize_stem("projectId") == "project"
    assert normalize_stem("model_id") == "model"
    assert normalize_stem("/api/v1/categories") == "category"
    assert normalize_stem("status_id") == "status"
    # Plurals in "-ses": the singular keeps its "e" unless the stem itself ends in a sibilant.
    for plural, singular in (
        ("/api/v2/meta/bases", "base"), ("cases", "case"), ("releases", "release"), ("houses", "house"),
        ("addresses", "address"), ("statuses", "status"), ("processes", "process"),
    ):
        assert normalize_stem(plural) == singular
        assert normalize_stem(f"{singular}Id") == singular

    pool = SeedPool()
    pool.record_container_id("/v1/projects/", "alice", "proj-alice")
    pool.record_container_id("/v1/projects/", "bob", "proj-bob")
    assert pool.ids_for_path("/v1/projects/", actor="alice") == ["proj-alice"]
    assert pool.ids_for_stem("projectId", actor="bob") == ["proj-bob"]
    assert pool.ids_for_stem("projectId") == ["proj-alice", "proj-bob"]


def test_block1_container_only_and_query_scoped_bola_scan(tmp_path: Path) -> None:
    """Container-only GET /v1/workspaces/ unlocks query-scoped GET/POST/PATCH/DELETE /v1/records?workspaceId=."""
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "QueryScopedAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/v1/users/me": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/v1/workspaces/": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/v1/records": {
                "get": {
                    "parameters": [{"name": "workspaceId", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                },
                "post": {
                    "parameters": [{"name": "workspaceId", "in": "query", "required": True, "schema": {"type": "string"}}],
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
                },
            },
            "/v1/records/{id}": {
                "parameters": [{"name": "workspaceId", "in": "query", "required": True, "schema": {"type": "string"}}],
                "get": {"responses": {"200": {"description": "ok"}}},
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
                    "responses": {"200": {"description": "ok"}},
                },
                "delete": {"responses": {"204": {"description": "deleted"}}},
            },
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    records: dict[str, dict[str, Any]] = {
        "rec-1": {"id": "rec-1", "workspaceId": "ws-alice", "title": "Alice Secret Record"},
        "rec-2": {"id": "rec-2", "workspaceId": "ws-bob", "title": "Bob Secret Record"},
    }
    seq = 10
    token_user = {"tok-alice": ("u-alice", "ws-alice"), "tok-bob": ("u-bob", "ws-bob")}

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        auth = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if auth not in token_user:
            return httpx.Response(401, json={"error": "unauth"})
        uid, own_ws = token_user[auth]
        path = req.url.path.rstrip("/") or "/"
        ws = req.url.params.get("workspaceId")

        if path == "/v1/users/me":
            return httpx.Response(200, json={"id": uid, "email": f"{uid}@example.test", "role": "member"})
        if path == "/v1/workspaces":
            return httpx.Response(200, json=[{"id": own_ws, "name": f"Workspace {uid}"}])
        if path == "/v1/records":
            if not ws:
                return httpx.Response(400, json={"error": "workspaceId required"})
            if ws != own_ws:
                return httpx.Response(403, json={"error": "forbidden workspace"})
            if req.method == "GET":
                return httpx.Response(200, json=[r for r in records.values() if r["workspaceId"] == ws])
            if req.method == "POST":
                seq += 1
                body = json.loads(req.content.decode("utf-8"))
                rid = f"rec-{seq}"
                rec = {"id": rid, "workspaceId": ws, "title": body.get("title", "untitled")}
                records[rid] = rec
                return httpx.Response(201, json=rec)
        if path.startswith("/v1/records/"):
            if not ws:
                return httpx.Response(400, json={"error": "workspaceId required"})
            if ws != own_ws:
                return httpx.Response(403, json={"error": "forbidden workspace"})
            rid = path.split("/")[-1]
            rec = records.get(rid)
            if rec is None:
                return httpx.Response(404, json={"error": "not found"})
            # Intentional BOLA: checks ws == own_ws, forgets to check rec["workspaceId"] == ws!
            if req.method == "GET":
                return httpx.Response(200, json=rec)
            if req.method == "PATCH":
                body = json.loads(req.content.decode("utf-8"))
                rec.update(body)
                return httpx.Response(200, json=rec)
            if req.method == "DELETE":
                del records[rid]
                return httpx.Response(204)
        return httpx.Response(404, json={"error": "unknown"})

    cfg = RunConfig(
        target=TargetConfig(base_url="http://test.local", openapi=spec_path, disposable=True),
        actors=[
            Actor(name="alice", role="member", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-alice")),
            Actor(name="bob", role="member", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-bob")),
        ],
        budget=BudgetConfig(max_requests=400, timeout_seconds=30),
        grid=GridConfig(max_seeds_per_operation=2, enable_write_delete=True),
        output_dir=tmp_path / "out",
    )
    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    assert summary.seed_count >= 2
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /v1/records/{id}" in violated_ops
    assert "PATCH /v1/records/{id}" in violated_ops
    assert "DELETE /v1/records/{id}" in violated_ops


def test_block2_fk_aware_fixture_creation_and_observed_value_patch_fallback() -> None:
    """FK-aware POST fills model_id, status_id, and bare-integer FK fields from SeedPool; PATCH falls back to observed values."""
    spec = OpenAPISpec(
        {
            "openapi": "3.0.3",
            "info": {"title": "FkAPI", "version": "1.0"},
            "paths": {
                "/api/v1/models": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/v1/statuslabels": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/v1/projects": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/v1/assets": {
                    "get": {"responses": {"200": {"description": "ok"}}},
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name", "model_id", "status_id", "project"],
                                        "properties": {
                                            "name": {"type": "string"},
                                            "model_id": {"type": "integer"},
                                            "status_id": {"type": "integer"},
                                            "project": {"type": "integer"},
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "ok"}},
                    },
                },
                "/api/v1/assets/{id}": {
                    "get": {"responses": {"200": {"description": "ok"}}},
                    "patch": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"category_code": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    },
                    "delete": {"responses": {"204": {"description": "ok"}}},
                },
            },
        }
    )

    store: dict[str, dict[str, Any]] = {}
    valid_codes = {"CAT-ALPHA", "CAT-BETA"}

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "POST" and path == "/api/v1/assets":
            body = json.loads(req.content.decode("utf-8"))
            if body.get("model_id") != 42 or body.get("status_id") != 7 or body.get("project") != 99:
                return httpx.Response(422, json={"error": "invalid foreign key", "got": body})
            obj = {"id": "101", "name": body["name"], "category_code": "CAT-ALPHA"}
            store["101"] = obj
            return httpx.Response(201, json=obj)
        if req.method == "PATCH" and path == "/api/v1/assets/101":
            body = json.loads(req.content.decode("utf-8"))
            if body.get("category_code") not in valid_codes:
                return httpx.Response(400, json={"error": "invalid category_code format"})
            store["101"].update(body)
            return httpx.Response(200, json=store["101"])
        if req.method == "DELETE" and path == "/api/v1/assets/101":
            store.pop("101", None)
            return httpx.Response(204)
        return httpx.Response(404)

    pool = SeedPool()
    pool.record_container_id("/api/v1/models", "alice", "42")
    pool.record_container_id("/api/v1/statuslabels", "alice", "7")
    pool.record_container_id("/api/v1/projects", "alice", "99")
    pool.add(
        Resource(
            resource_id="1",
            owner="alice",
            operation_path="/api/v1/assets/{id}",
            item_path="/api/v1/assets/1",
            collection_path="/api/v1/assets",
            body={"id": "1", "name": "Existing", "category_code": "CAT-BETA"},
        )
    )

    actors = [Actor(name="alice", role="admin", auth=AuthConfig(type="bearer", static_value="tok-a"))]
    with HTTPClient(
        base_url="http://test.local",
        actors=actors,
        budget=RequestBudget(50),
        deadline=Deadline(30),
        openapi=spec,
        transport=httpx.MockTransport(handler),
    ) as client:
        fm = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier())
        fx = fm.create_fixture(owner="alice", collection_path="/api/v1/assets")
        assert fx is not None
        assert fx.resource.resource_id == "101"

        # Synthetic invalid value returns 400 -> automatically retries with observed valid value "CAT-BETA"
        mut_obs = fm.mutate_fixture(fx, actor="alice", changes={"category_code": "falsifyrest-canary-bad"}, method="PATCH")
        assert mut_obs is not None and mut_obs.is_2xx
        assert store["101"]["category_code"] == "CAT-BETA"
        assert fm.cleanup(fx) is True

        # Regression: scalar (non-dict) request_schema payload must never raise ValueError in _fill_foreign_keys
        scalar_op = spec.get("POST", "/api/v1/assets")
        assert scalar_op is not None
        assert fm._fill_foreign_keys(scalar_op, "alice", "test-val") == "test-val"


def test_block3_role_concept_split_and_soft_refusal() -> None:
    """ROLE_CONCEPT_SPLIT detects parent-refused / child-allowed non-empty leaks (incl. soft-403) and ignores empty lists."""
    actors = {
        "admin": Actor(name="admin", role="admin", tenant="t1"),
        "noperm": Actor(name="noperm", role="no_permission", tenant="t1"),
    }

    def mk_obs(actor: str, path: str, op_key: str, status: int, body: Any) -> Observation:
        return Observation(
            probe=Probe("p", actor, "GET", path, tag="function_probe"),
            status_code=status,
            body_json=body,
            content_type="application/json",
            operation_key=op_key,
        )

    observations = [
        # Alive anchor for both actors
        mk_obs("admin", "/api/v1/widgets", "GET /api/v1/widgets", 200, {"rows": [{"id": 1, "name": "W1"}]}),
        mk_obs("admin", "/api/v1/widgets", "GET /api/v1/widgets", 200, {"rows": [{"id": 1, "name": "W1"}]}),
        # noperm gets HTTP 403 on parent /api/v1/widgets (2x)
        mk_obs("noperm", "/api/v1/widgets", "GET /api/v1/widgets", 403, {"error": "forbidden"}),
        mk_obs("noperm", "/api/v1/widgets", "GET /api/v1/widgets", 403, {"error": "forbidden"}),
        # noperm gets non-empty records on child /api/v1/widgets/dropdown (2x) -> VIOLATED (ROLE_CONCEPT_SPLIT)
        mk_obs("noperm", "/api/v1/widgets/dropdown", "GET /api/v1/widgets/dropdown", 200, {"results": [{"id": 1, "text": "W1"}]}),
        mk_obs("noperm", "/api/v1/widgets/dropdown", "GET /api/v1/widgets/dropdown", 200, {"results": [{"id": 1, "text": "W1"}]}),
        # noperm gets empty list on child /api/v1/widgets/empty -> must NOT fire
        mk_obs("noperm", "/api/v1/widgets/empty", "GET /api/v1/widgets/empty", 200, {"results": []}),
        mk_obs("noperm", "/api/v1/widgets/empty", "GET /api/v1/widgets/empty", 200, {"results": []}),
        # Soft-403 JSON envelope on /api/v1/licenses (2x) + non-empty child /api/v1/licenses/list -> VIOLATED
        mk_obs("admin", "/api/v1/licenses", "GET /api/v1/licenses", 200, {"rows": [{"id": 9, "name": "Lic"}]}),
        mk_obs("noperm", "/api/v1/licenses", "GET /api/v1/licenses", 200, {"status": "error", "messages": "Insufficient permissions."}),
        mk_obs("noperm", "/api/v1/licenses", "GET /api/v1/licenses", 200, {"status": "error", "messages": "Insufficient permissions."}),
        mk_obs("noperm", "/api/v1/licenses/list", "GET /api/v1/licenses/list", 200, [{"id": 9, "name": "Lic"}]),
    ]

    anomalies = analyze_role_lattice(observations=observations, actors=actors)
    split_ops = {a.operation for a in anomalies if a.kind == "ROLE_CONCEPT_SPLIT"}
    assert "GET /api/v1/widgets/dropdown" in split_ops
    assert "GET /api/v1/licenses/list" in split_ops
    assert "GET /api/v1/widgets/empty" not in split_ops

    for anom in anomalies:
        if anom.kind == "ROLE_CONCEPT_SPLIT":
            case = adjudicate_role_anomaly(anom)
            assert case.verdict == Verdict.VIOLATED
            assert case.evidence_tier == EvidenceTier.ROLE_CONCEPT_SPLIT
            assert anom.anchor.source == ScopeEvidenceSource.ROLE_CONCEPT_SPLIT


def test_block4_admin_subject_exposure_and_dropdown_stub_fp_guards() -> None:
    """Block 4 suppresses admin non-refusal subject exposure and compact dropdown stubs, while keeping real leaks."""
    # 4a. Subject exposure: admin & same-tenant teammate reading colleague email without refusal are skipped;
    #     cross-tenant outsider reading email OR same-tenant teammate reading secret token IS flagged.
    actors = {
        "alice": Actor(name="alice", role="user", tenant="t1"),
        "admin": Actor(name="admin", role="super_admin", tenant="t1"),
        "teammate": Actor(name="teammate", role="viewer", tenant="t1"),
        "outsider": Actor(name="outsider", role="viewer", tenant="t2"),
    }
    id_vals = {
        "alice": frozenset({"alice.private@example.test", "sk_live_alicesecret999"}),
        "admin": frozenset({"admin@example.test"}),
        "teammate": frozenset({"teammate@example.test"}),
        "outsider": frozenset({"outsider@example.test"}),
    }
    obs = [
        Observation(
            probe=Probe("p1", "admin", "GET", "/api/users", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "email": "alice.private@example.test"}],
            content_type="application/json",
            operation_key="GET /api/users",
        ),
        Observation(
            probe=Probe("p2", "admin", "GET", "/api/users", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "email": "alice.private@example.test"}],
            content_type="application/json",
            operation_key="GET /api/users",
        ),
        Observation(
            probe=Probe("p3", "teammate", "GET", "/api/users", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "email": "alice.private@example.test"}],
            content_type="application/json",
            operation_key="GET /api/users",
        ),
        Observation(
            probe=Probe("p4", "teammate", "GET", "/api/users", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "email": "alice.private@example.test"}],
            content_type="application/json",
            operation_key="GET /api/users",
        ),
        Observation(
            probe=Probe("p5", "outsider", "GET", "/api/users", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "email": "alice.private@example.test"}],
            content_type="application/json",
            operation_key="GET /api/users",
        ),
        Observation(
            probe=Probe("p6", "outsider", "GET", "/api/users", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "email": "alice.private@example.test"}],
            content_type="application/json",
            operation_key="GET /api/users",
        ),
        Observation(
            probe=Probe("p7", "teammate", "GET", "/api/keys", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "token": "sk_live_alicesecret999"}],
            content_type="application/json",
            operation_key="GET /api/keys",
        ),
        Observation(
            probe=Probe("p8", "teammate", "GET", "/api/keys", tag="function_probe"),
            status_code=200,
            body_json=[{"id": 1, "token": "sk_live_alicesecret999"}],
            content_type="application/json",
            operation_key="GET /api/keys",
        ),
    ]
    events = analyze_subject_exposure(observations=obs, actors=actors, identity_values=id_vals)
    flagged_pairs = {(e.tester, e.operation) for e in events}
    assert ("admin", "GET /api/users") not in flagged_pairs
    assert ("teammate", "GET /api/users") not in flagged_pairs
    assert ("outsider", "GET /api/users") in flagged_pairs
    assert ("teammate", "GET /api/keys") in flagged_pairs

    # 4b. Compact dropdown stub in LISTING after BY_ID 403 is NOT flagged as CROSS_CHANNEL_DENIAL;
    #     full object / sensitive-field LISTING leak IS still flagged!
    spec = OpenAPISpec(
        {
            "openapi": "3.0.3",
            "info": {"title": "StubAPI", "version": "1.0"},
            "paths": {
                "/api/me": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/clients": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/clients/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/secrets": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/secrets/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            },
        }
    )
    rich_client = {
        "id": "10",
        "name": "Acme Corp",
        "visible": True,
        "email": "billing@acme.test",
        "phone": "+15551234567",
        "address": "123 Main St",
        "budget": 50000,
        "vatId": "VAT-999",
    }
    rich_secret = {
        "id": "20",
        "name": "Prod Key",
        "visible": True,
        "secret_body": "top-secret-payload-xyz",
        "owner_note": "do-not-share",
        "region": "us-east",
        "tier": "gold",
    }

    def stub_handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization", "")
        is_owner = "tok-a" in auth
        if req.url.path == "/api/me":
            return httpx.Response(200, json={"id": "a" if is_owner else "b", "role": "admin" if is_owner else "user"})
        if req.url.path == "/api/clients/10":
            return httpx.Response(200, json=rich_client) if is_owner else httpx.Response(403, json={"error": "denied"})
        if req.url.path == "/api/clients":
            # Compact 3-key dropdown stub (<50% of 8 detail keys, only display/id fields)
            return httpx.Response(200, json=[{"id": "10", "name": "Acme Corp", "visible": True}])
        if req.url.path == "/api/secrets/20":
            return httpx.Response(200, json=rich_secret) if is_owner else httpx.Response(403, json={"error": "denied"})
        if req.url.path == "/api/secrets":
            # Leaks non-stub string field "secret_body" even though only 3 keys!
            return httpx.Response(200, json=[{"id": "20", "name": "Prod Key", "secret_body": "top-secret-payload-xyz"}])
        return httpx.Response(404)

    grid_actors = [
        Actor(name="owner", role="admin", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
        Actor(name="tester", role="user", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-b")),
    ]
    with HTTPClient(
        base_url="http://test.local",
        actors=grid_actors,
        budget=RequestBudget(100),
        deadline=Deadline(30),
        openapi=spec,
        transport=httpx.MockTransport(stub_handler),
    ) as client:
        ident = IdentityBinder(client=client, openapi=spec)
        ident.bootstrap()
        fm = FixtureManager(client=client, openapi=spec)
        runner = ExperimentRunner(client=client, identity=ident, fixtures=fm)
        executor = CellExecutor(client=client, openapi=spec, runner=runner, fixtures=fm, identity=ident)
        resolver = GridResolver(executor=executor, actors=client.actors)

        client_res = Resource("10", "owner", "/api/clients/{id}", "/api/clients/10", "/api/clients", body={"id": "10", "name": "Acme Corp"})
        client_cases = [adjudicate_grid_evidence(ev) for ev in resolver.resolve_case(resource=client_res, tester_name="tester", action=Action.READ)]
        assert not any(c.verdict == Verdict.VIOLATED for c in client_cases)

        secret_res = Resource("20", "owner", "/api/secrets/{id}", "/api/secrets/20", "/api/secrets", body={"id": "20", "name": "Prod Key"})
        secret_cases = [adjudicate_grid_evidence(ev) for ev in resolver.resolve_case(resource=secret_res, tester_name="tester", action=Action.READ)]
        assert any(c.verdict == Verdict.VIOLATED and c.operation == "GET /api/secrets" for c in secret_cases)


def test_block5_structural_graph_llm_proposer_validation_caching_and_responses_api(tmp_path: Path) -> None:
    """Block 5 builds zero-live-data graph, supports /chat/completions & /responses, validates strictly, and caches."""
    spec = OpenAPISpec(
        {
            "openapi": "3.0.3",
            "info": {"title": "GraphAPI", "version": "1.0"},
            "paths": {
                "/v1/workspaces/": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/v1/boards": {
                    "get": {
                        "parameters": [{"name": "scope_ref", "in": "query", "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "ok"}},
                    },
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name", "ws_ref"],
                                        "properties": {
                                            "name": {"type": "string"},
                                            "ws_ref": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "ok"}},
                    },
                },
                "/v1/boards/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/v1/boards/export": {"get": {"responses": {"200": {"description": "ok"}}}},
            },
        }
    )

    graph = build_structural_graph(
        spec,
        seeded_collections=["/v1/workspaces/"],
        empty_collections=["/v1/boards"],
    )
    assert "/v1/workspaces/" in graph["seeded_collections"]
    assert "/v1/boards" in graph["empty_collections"]

    llm_body = {
        "channels": [
            {"name": "EXPORT", "path_template": "/v1/boards/export", "query": {}},
            {"name": "FAKE", "path_template": "/v1/hallucinated", "query": {}},
        ],
        "param_producers": [
            {"consumer_op": "GET /v1/boards", "param_name": "scope_ref", "param_in": "query", "producer_path": "/v1/workspaces/"},
            {"consumer_op": "POST /v1/boards", "param_name": "ws_ref", "param_in": "body", "producer_path": "/v1/workspaces/"},
            # Hallucinated entries that must be dropped:
            {"consumer_op": "GET /v1/boards", "param_name": "nonexistent_qp", "param_in": "query", "producer_path": "/v1/workspaces/"},
            {"consumer_op": "POST /v1/boards", "param_name": "ws_ref", "param_in": "body", "producer_path": "/v1/fake"},
        ],
        "sample_payloads": {
            "POST /v1/boards": {"name": "Alpha Board", "ws_ref": "placeholder", "hallucinated_field": 123},
            "POST /v1/fake": {"name": "Nope"},
        },
    }

    seen_urls: list[str] = []

    def responses_handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        # Verify request payload uses /responses format and never contains live secrets
        sent = json.loads(req.content.decode("utf-8"))
        assert "instructions" in sent and "input" in sent
        return httpx.Response(200, json={"output_text": json.dumps(llm_body)})

    cfg = LLMConfig(
        enabled=True,
        provider="openai_responses",
        base_url="http://llm.local/v1/responses",
        model="gpt-5-mini",
        cache_dir=tmp_path / "llm-cache",
        max_calls=2,
    )
    proposer = LLMProposer(cfg, transport=httpx.MockTransport(responses_handler))
    proposals = proposer.propose_from_structural_graph(
        spec,
        seeded_collections=["/v1/workspaces/"],
        empty_collections=["/v1/boards"],
    )
    assert proposer.calls_made == 1
    assert proposer.cache_hits == 0
    assert seen_urls == ["http://llm.local/v1/responses"]
    assert [c.path_template for c in proposals.declared_channels] == ["/v1/boards/export"]
    assert len(proposals.param_producers) == 2
    assert proposals.sample_payloads == {"POST /v1/boards": {"name": "Alpha Board", "ws_ref": "placeholder"}}

    # Second call hits disk cache with 0 new HTTP calls
    proposer2 = LLMProposer(cfg, transport=httpx.MockTransport(responses_handler))
    proposals2 = proposer2.propose_from_structural_graph(
        spec,
        seeded_collections=["/v1/workspaces/"],
        empty_collections=["/v1/boards"],
    )
    assert proposer2.calls_made == 0
    assert proposer2.cache_hits == 1
    assert proposals2 == proposals


def test_block5_pipeline_llm_param_producer_and_sample_payload_e2e(tmp_path: Path) -> None:
    """End-to-end: 1-call LLM structural graph unlocks non-matching-stem query param + POST sample payload."""
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "OpaqueScopeAPI", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/v1/me": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/v1/containers/": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/v1/items": {
                "get": {
                    "parameters": [{"name": "ctx", "in": "query", "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                },
                "post": {
                    "parameters": [{"name": "ctx", "in": "query", "schema": {"type": "string"}}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["label", "mode"],
                                    "properties": {
                                        "label": {"type": "string"},
                                        "mode": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "ok"}},
                },
            },
            "/v1/items/{id}": {
                "parameters": [{"name": "ctx", "in": "query", "schema": {"type": "string"}}],
                "get": {"responses": {"200": {"description": "ok"}}},
                "delete": {"responses": {"204": {"description": "ok"}}},
            },
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    items: dict[str, dict[str, Any]] = {
        "it-1": {"id": "it-1", "ctx": "c-alice", "label": "Alice Item", "mode": "STRICT"},
        "it-2": {"id": "it-2", "ctx": "c-bob", "label": "Bob Item", "mode": "STRICT"},
    }
    seq = 10
    tok_map = {"tok-a": ("ua", "c-alice"), "tok-b": ("ub", "c-bob")}

    def target_handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        tok = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if tok not in tok_map:
            return httpx.Response(401, json={"error": "unauth"})
        uid, own_ctx = tok_map[tok]
        path = req.url.path.rstrip("/") or "/"
        ctx = req.url.params.get("ctx")
        if path == "/v1/me":
            return httpx.Response(200, json={"id": uid, "role": "user"})
        if path == "/v1/containers":
            return httpx.Response(200, json=[{"id": own_ctx, "name": f"Container {uid}"}])
        if path == "/v1/items":
            if not ctx or ctx != own_ctx:
                return httpx.Response(400, json={"error": "ctx required"})
            if req.method == "GET":
                return httpx.Response(200, json=[it for it in items.values() if it["ctx"] == ctx])
            if req.method == "POST":
                body = json.loads(req.content.decode("utf-8"))
                # Only accepts mode == "STRICT" (not synthetic string), proving sample_payload fallback works!
                if body.get("mode") != "STRICT":
                    return httpx.Response(422, json={"error": "invalid mode"})
                seq += 1
                nid = f"it-{seq}"
                obj = {"id": nid, "ctx": ctx, "label": body.get("label", "x"), "mode": "STRICT"}
                items[nid] = obj
                return httpx.Response(201, json=obj)
        if path.startswith("/v1/items/"):
            if not ctx or ctx != own_ctx:
                return httpx.Response(400, json={"error": "ctx required"})
            iid = path.split("/")[-1]
            obj = items.get(iid)
            if obj is None:
                return httpx.Response(404)
            if req.method == "GET":
                return httpx.Response(200, json=obj)
            if req.method == "DELETE":
                del items[iid]
                return httpx.Response(204)
        return httpx.Response(404)

    def llm_handler(req: httpx.Request) -> httpx.Response:
        proposal = {
            "channels": [],
            "param_producers": [
                {"consumer_op": "GET /v1/items", "param_name": "ctx", "param_in": "query", "producer_path": "/v1/containers/"}
            ],
            "sample_payloads": {
                "POST /v1/items": {"label": "Test Fixture", "mode": "STRICT"},
            },
        }
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(proposal)}}]},
        )

    cfg = RunConfig(
        target=TargetConfig(base_url="http://test.local", openapi=spec_path, disposable=True),
        actors=[
            Actor(name="alice", role="user", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor(name="bob", role="user", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ],
        budget=BudgetConfig(max_requests=400, timeout_seconds=30),
        grid=GridConfig(max_seeds_per_operation=2, enable_write_delete=True),
        llm=LLMConfig(
            enabled=True,
            provider="openai_compat",
            base_url="http://llm.local/v1",
            model="gpt-5-mini",
            cache_dir=tmp_path / "cache",
            max_calls=1,
        ),
        output_dir=tmp_path / "out",
    )
    summary = run_scan(
        cfg,
        transport=httpx.MockTransport(target_handler),
        llm_transport=httpx.MockTransport(llm_handler),
    )
    assert summary.seed_count >= 2
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /v1/items/{id}" in violated_ops
    assert "DELETE /v1/items/{id}" in violated_ops


def test_embedded_child_harvest_sub_get_and_anonymous_delete(tmp_path: Path) -> None:
    """Embedded child harvesting unlocks nested /prompts/{id}, item sub-GET /runs/{id}/related, and anonymous DELETE."""
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "NestedAPI", "version": "1.0"},
        "paths": {
            "/v1/me": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
            "/v1/sets": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
                "post": {
                    "security": [{"bearer": []}],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}}}},
                    "responses": {"201": {"description": "ok"}},
                },
            },
            "/v1/sets/{id}": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
                # Intentionally empty security [] in spec, yet server excludes anonymous from listing -> must still catch anonymous DELETE!
                "delete": {"security": [], "responses": {"204": {"description": "ok"}}},
            },
            "/v1/sets/{id}/related": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
            },
            "/v1/sets/prompts/{id}": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
            },
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    sets: dict[str, dict[str, Any]] = {
        "s1": {"id": "s1", "owner": "ua", "name": "Alice Set", "prompts": [{"id": "p1", "text": "Alice Prompt"}]},
        "s2": {"id": "s2", "owner": "ub", "name": "Bob Set", "prompts": [{"id": "p2", "text": "Bob Prompt"}]},
    }
    prompts: dict[str, dict[str, Any]] = {
        "p1": {"id": "p1", "owner": "ua", "text": "Alice Prompt"},
        "p2": {"id": "p2", "owner": "ub", "text": "Bob Prompt"},
    }
    seq = 10
    tok_user = {"tok-a": "ua", "tok-b": "ub"}

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        tok = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        uid = tok_user.get(tok)
        path = req.url.path.rstrip("/")
        if path == "/v1/me":
            return httpx.Response(200, json={"id": uid, "role": "user"}) if uid else httpx.Response(401)
        if path == "/v1/sets":
            if not uid:
                return httpx.Response(401, json={"error": "unauth"})
            if req.method == "GET":
                # List view omits embedded prompts (forcing detail fetch to discover them!)
                return httpx.Response(200, json=[{"id": s["id"], "name": s["name"]} for s in sets.values() if s["owner"] == uid])
            if req.method == "POST":
                seq += 1
                sid = f"s{seq}"
                body = json.loads(req.content.decode("utf-8"))
                sets[sid] = {"id": sid, "owner": uid, "name": body.get("name", "x"), "prompts": []}
                return httpx.Response(201, json={"id": sid, "name": sets[sid]["name"]})
        if path.startswith("/v1/sets/prompts/"):
            if not uid:
                return httpx.Response(401)
            pid = path.split("/")[-1]
            p = prompts.get(pid)
            # BOLA: any authenticated user can read any prompt by ID
            return httpx.Response(200, json=p) if p else httpx.Response(404)
        if path.endswith("/related") and path.startswith("/v1/sets/"):
            if not uid:
                return httpx.Response(401)
            sid = path.split("/")[-2]
            s = sets.get(sid)
            return httpx.Response(200, json={"id": sid, "related": [f"rel-{sid}"]}) if s else httpx.Response(404)
        if path.startswith("/v1/sets/"):
            sid = path.split("/")[-1]
            s = sets.get(sid)
            if s is None:
                return httpx.Response(404)
            if req.method == "GET":
                if not uid or s["owner"] != uid:
                    return httpx.Response(403, json={"error": "denied"})
                return httpx.Response(200, json=s)
            if req.method == "DELETE":
                # Vulnerability: even anonymous can delete!
                del sets[sid]
                return httpx.Response(204)
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://test.local", openapi=spec_path, disposable=True),
        actors=[
            Actor(name="anonymous", role="ANONYMOUS", anonymous=True),
            Actor(name="alice", role="user", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor(name="bob", role="user", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ],
        budget=BudgetConfig(max_requests=500, timeout_seconds=30),
        grid=GridConfig(max_seeds_per_operation=2, enable_write_delete=True, allow_non_refusal_owner_field=True),
        output_dir=tmp_path / "out",
    )
    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated = {(f.operation, f.tester) for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert ("DELETE /v1/sets/{id}", "anonymous") in violated
    assert any(op == "GET /v1/sets/{id}/related" for op, _ in violated)
    assert any(op == "GET /v1/sets/prompts/{id}" for op, _ in violated)


def test_2param_association_and_post_bfla_and_observed_param_concept_split(tmp_path: Path) -> None:
    """Tests 2-param POST/DELETE associations, 0-param POST BFLA, and 1-param observed-value ROLE_CONCEPT_SPLIT."""
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "AssocAndSplitAPI", "version": "1.0"},
        "security": [{"bearer": []}],
        "paths": {
            "/api/me": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/groups": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/groups/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/groups/{id}/members/{userId}": {
                "post": {"responses": {"200": {"description": "ok"}}},
                "delete": {"responses": {"200": {"description": "ok"}}},
            },
            "/api/categories": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "post": {
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}}}},
                    "responses": {"201": {"description": "ok"}},
                },
            },
            "/api/categories/{id}": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "delete": {"responses": {"204": {"description": "ok"}}},
            },
            "/api/categories/{item_type}/dropdown": {
                "get": {"responses": {"200": {"description": "ok"}}},
            },
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    memberships: set[tuple[str, str]] = set()
    cats: dict[str, dict[str, Any]] = {"1": {"id": "1", "name": "Laptops", "category_type": "asset"}}
    seq = 10
    tok_role = {"tok-adm": ("u-adm", "admin"), "tok-low": ("u-low", "no_permission")}

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        tok = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if tok not in tok_role:
            return httpx.Response(401)
        uid, role = tok_role[tok]
        path = req.url.path.rstrip("/")
        if path == "/api/me":
            return httpx.Response(200, json={"id": uid, "role": role})
        if path == "/api/groups":
            return httpx.Response(200, json=[{"id": "g1", "name": "Core"}]) if role == "admin" else httpx.Response(403)
        if path == "/api/groups/g1":
            return httpx.Response(200, json={"id": "g1", "name": "Core"}) if role == "admin" else httpx.Response(403)
        if path.startswith("/api/groups/g1/members/"):
            target_uid = path.split("/")[-1]
            # BOLA: forgets role check on both POST and DELETE association!
            if req.method == "POST":
                memberships.add(("g1", target_uid))
                return httpx.Response(200, json={"ok": True, "added": target_uid})
            if req.method == "DELETE":
                memberships.discard(("g1", target_uid))
                return httpx.Response(200, json={"ok": True, "removed": target_uid})
        if path == "/api/categories":
            if req.method == "GET":
                return httpx.Response(200, json=list(cats.values())) if role == "admin" else httpx.Response(403)
            if req.method == "POST":
                # BFLA: no_permission refused GET /api/categories (403) yet allowed POST /api/categories!
                seq += 1
                cid = str(seq)
                body = json.loads(req.content.decode("utf-8"))
                cats[cid] = {"id": cid, "name": body.get("name", "c"), "category_type": "asset"}
                return httpx.Response(201, json={"status": "success", "payload": cats[cid]})
        if path == "/api/categories/asset/dropdown":
            # BFLA: no_permission refused GET /api/categories (403) yet allowed GET /api/categories/asset/dropdown!
            return httpx.Response(200, json={"results": [{"id": "1", "text": "Laptops"}]})
        if path.startswith("/api/categories/"):
            cid = path.split("/")[-1]
            if req.method == "GET":
                return httpx.Response(200, json=cats[cid]) if (role == "admin" and cid in cats) else httpx.Response(403)
            if req.method == "DELETE":
                cats.pop(cid, None)
                return httpx.Response(204)
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://test.local", openapi=spec_path, disposable=True),
        actors=[
            Actor(name="admin", role="admin", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-adm")),
            Actor(name="noperm", role="no_permission", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-low")),
        ],
        budget=BudgetConfig(max_requests=500, timeout_seconds=30),
        grid=GridConfig(max_seeds_per_operation=2, enable_write_delete=True),
        output_dir=tmp_path / "out",
    )
    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "POST /api/groups/{id}/members/{userId}" in violated_ops
    assert "DELETE /api/groups/{id}/members/{userId}" in violated_ops
    assert "GET /api/categories/{item_type}/dropdown" in violated_ops
    assert "POST /api/categories" in violated_ops
    # Verify guaranteed cleanup deleted all temporary POST-probed categories and detached memberships
    assert set(cats.keys()) == {"1"}
    assert len(memberships) == 0


def test_append_only_patch_parent_listing_fallback_and_no_public_refute_on_write(tmp_path: Path) -> None:
    """Append-only child PATCH (no DELETE in OpenAPI) succeeds; LISTING falls back to parent; WRITE is never REFUTED public."""
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "AppendOnlyAPI", "version": "1.0"},
        "paths": {
            "/v1/me": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
            "/v1/docs": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
            "/v1/docs/{id}": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
            "/v1/docs/{id}/revisions": {
                "post": {
                    "security": [{"bearer": []}],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"body": {"type": "string"}}}}}},
                    "responses": {"201": {"description": "ok"}},
                }
            },
            # Intentionally no DELETE and empty security [] on PATCH
            "/v1/doc_revisions/{id}": {
                "get": {"security": [], "responses": {"200": {"description": "ok"}}},
                "patch": {
                    "security": [],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"body": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    docs = {
        "d1": {"id": "d1", "owner": "ua", "revisions": [{"id": "r1", "body": "v1"}]},
        "d2": {"id": "d2", "owner": "ub", "revisions": [{"id": "r2", "body": "v2"}]},
    }
    revs: dict[str, dict[str, Any]] = {
        "r1": {"id": "r1", "doc": "d1", "body": "v1"},
        "r2": {"id": "r2", "doc": "d2", "body": "v2"},
    }
    seq = 10
    tok_user = {"tok-a": "ua", "tok-b": "ub"}

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        tok = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        uid = tok_user.get(tok)
        path = req.url.path.rstrip("/")
        if path == "/v1/me":
            return httpx.Response(200, json={"id": uid, "role": "user"}) if uid else httpx.Response(401)
        if path == "/v1/docs":
            if not uid:
                return httpx.Response(401)
            return httpx.Response(200, json=[d for d in docs.values() if d["owner"] == uid])
        if path.endswith("/revisions") and path.startswith("/v1/docs/") and req.method == "POST":
            did = path.split("/")[-2]
            if not uid or docs[did]["owner"] != uid:
                return httpx.Response(403)
            seq += 1
            rid = f"r{seq}"
            body = json.loads(req.content.decode("utf-8"))
            rev = {"id": rid, "doc": did, "body": body.get("body", "init")}
            revs[rid] = rev
            docs[did]["revisions"].append(rev)
            return httpx.Response(201, json=rev)
        if path.startswith("/v1/docs/"):
            did = path.split("/")[-1]
            if not uid or docs.get(did, {}).get("owner") != uid:
                return httpx.Response(200, json={})  # soft empty omission on parent!
            return httpx.Response(200, json=docs[did])
        if path.startswith("/v1/doc_revisions/"):
            rid = path.split("/")[-1]
            rev = revs.get(rid)
            if rev is None:
                return httpx.Response(404)
            if req.method == "GET":
                # Auth required for anonymous, but BOLA across authenticated users!
                return httpx.Response(200, json=rev) if uid else httpx.Response(401)
            if req.method == "PATCH":
                if not uid:
                    return httpx.Response(401)
                body = json.loads(req.content.decode("utf-8"))
                rev.update(body)
                return httpx.Response(200, json=rev)
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://test.local", openapi=spec_path, disposable=True),
        actors=[
            Actor(name="anonymous", role="ANONYMOUS", anonymous=True),
            Actor(name="alice", role="user", tenant="t1", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor(name="bob", role="user", tenant="t2", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ],
        budget=BudgetConfig(max_requests=500, timeout_seconds=30),
        grid=GridConfig(max_seeds_per_operation=2, enable_write_delete=True),
        output_dir=tmp_path / "out",
    )
    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated_ops = {f.operation for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert "GET /v1/doc_revisions/{id}" in violated_ops
    assert "PATCH /v1/doc_revisions/{id}" in violated_ops


def test_anon_child_parent_refusal_lower_role_mutation_anchor_and_assoc_fallback(tmp_path: Path) -> None:
    """Verifies anonymous embedded-child refusal anchor, cross-tenant LOWER_ROLE mutation anchor, and assoc fallback."""
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "AnchorAPI", "version": "1.0"},
        "paths": {
            "/v1/me": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
            "/v1/buckets": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
            },
            "/v1/buckets/{id}": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
            },
            "/v1/buckets/{id}/members/{userId}": {
                "post": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
                "delete": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}},
            },
            "/v1/buckets/entries": {
                "post": {
                    "security": [],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["title"], "properties": {"title": {"type": "string"}}}}}},
                    "responses": {"201": {"description": "ok"}},
                }
            },
            # Intentionally empty security [] on embedded child routes
            "/v1/buckets/entries/{id}": {
                "get": {"security": [], "responses": {"200": {"description": "ok"}}},
                "patch": {
                    "security": [],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"title": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "ok"}},
                },
                "delete": {"security": [], "responses": {"204": {"description": "ok"}}},
            },
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    buckets: dict[str, dict[str, Any]] = {
        "b1": {"id": "b1", "owner": "ua", "entries": [{"id": "e1", "title": "Secret Entry"}]},
    }
    entries: dict[str, dict[str, Any]] = {"e1": {"id": "e1", "title": "Secret Entry"}}
    seq = 10
    tok_map = {"tok-a": ("ua", "owner"), "tok-v": ("uv", "viewer"), "tok-b": ("ub", "owner")}

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq
        tok = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        uid, role = tok_map.get(tok, (None, None))
        path = req.url.path.rstrip("/")
        if path == "/v1/me":
            return httpx.Response(200, json={"id": uid, "role": role}) if uid else httpx.Response(401)
        if path == "/v1/buckets":
            if not uid:
                return httpx.Response(401, json={"error": "unauth"})
            return httpx.Response(200, json=[buckets["b1"]]) if uid in ("ua", "uv") else httpx.Response(200, json=[])
        if path == "/v1/buckets/b1":
            if uid in ("ua", "uv"):
                return httpx.Response(200, json=buckets["b1"])
            return httpx.Response(403, json={"error": "denied"})
        if path.startswith("/v1/buckets/b1/members/"):
            target_u = path.split("/")[-1]
            # 1st candidate returns 400 (already member), 2nd candidate succeeds (tests fallback!)
            if target_u == "uv":
                return httpx.Response(400, json={"error": "already member"})
            return httpx.Response(200, json={"ok": True})
        if path == "/v1/buckets/entries" and req.method == "POST":
            if role == "viewer":
                return httpx.Response(403)
            seq += 1
            eid = f"e{seq}"
            body = json.loads(req.content.decode("utf-8"))
            entries[eid] = {"id": eid, "title": body.get("title", "x")}
            return httpx.Response(201, json=entries[eid])
        if path.startswith("/v1/buckets/entries/"):
            eid = path.split("/")[-1]
            e = entries.get(eid)
            if e is None:
                return httpx.Response(404)
            if req.method == "GET":
                # Bug: anonymous AND outsider can read!
                return httpx.Response(200, json=e)
            if req.method == "PATCH":
                # Same-org viewer is refused 403, but cross-org bob succeeds!
                if role == "viewer":
                    return httpx.Response(403, json={"error": "viewer forbidden"})
                body = json.loads(req.content.decode("utf-8"))
                e.update(body)
                return httpx.Response(200, json=e)
            if req.method == "DELETE":
                if role == "viewer":
                    return httpx.Response(403, json={"error": "viewer forbidden"})
                del entries[eid]
                return httpx.Response(204)
        return httpx.Response(404)

    cfg = RunConfig(
        target=TargetConfig(base_url="http://test.local", openapi=spec_path, disposable=True),
        actors=[
            Actor(name="anonymous", role="ANONYMOUS", anonymous=True),
            Actor(name="owner_a", role="OWNER", tenant="org_a", auth=AuthConfig(type="bearer", static_value="tok-a")),
            Actor(name="viewer", role="VIEWER", tenant="org_a", auth=AuthConfig(type="bearer", static_value="tok-v")),
            Actor(name="owner_b", role="OWNER", tenant="org_b", auth=AuthConfig(type="bearer", static_value="tok-b")),
        ],
        budget=BudgetConfig(max_requests=600, timeout_seconds=30),
        grid=GridConfig(max_seeds_per_operation=2, enable_write_delete=True),
        output_dir=tmp_path / "out",
    )
    summary = run_scan(cfg, transport=httpx.MockTransport(handler))
    violated = {(f.operation, f.tester) for f in summary.findings if f.verdict == Verdict.VIOLATED}
    assert ("GET /v1/buckets/entries/{id}", "anonymous") in violated
    assert ("PATCH /v1/buckets/entries/{id}", "owner_b") in violated
    assert ("DELETE /v1/buckets/entries/{id}", "owner_b") in violated
    assert ("POST /v1/buckets/{id}/members/{userId}", "owner_b") in violated
    assert ("DELETE /v1/buckets/{id}/members/{userId}", "owner_b") in violated




