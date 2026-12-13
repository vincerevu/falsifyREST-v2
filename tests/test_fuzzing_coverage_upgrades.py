"""Unit tests for generalizable fuzzing coverage upgrades: flat-item BFS bridge, PUT-create, 422 repair."""
from __future__ import annotations

import json
from pathlib import Path

from falsifyrest.engine.fixture_payloads import repair_payload_from_error
from falsifyrest.grounding.harvest_nested import find_flat_item_operations
from falsifyrest.substrate.openapi import load_openapi


def test_find_flat_item_operations_bridges_nested_collections_to_flat_items(tmp_path: Path) -> None:
    p = tmp_path / "spec.json"
    p.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Test", "version": "1.0"},
                "paths": {
                    "/api/v2/meta/bases/{baseId}/tables": {"get": {"responses": {"200": {"description": "ok"}}}},
                    "/api/v2/meta/tables/{tableId}": {"get": {"responses": {"200": {"description": "ok"}}}},
                    "/api/v1/projects/{id}/tasks": {"get": {"responses": {"200": {"description": "ok"}}}},
                    "/api/v1/tasks/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
                },
            }
        ),
        encoding="utf-8",
    )
    spec = load_openapi(p)
    table_ops = find_flat_item_operations(spec, "/api/v2/meta/bases/{baseId}/tables")
    assert [op.path for op in table_ops] == ["/api/v2/meta/tables/{tableId}"]
    task_ops = find_flat_item_operations(spec, "/api/v1/projects/{id}/tasks")
    assert [op.path for op in task_ops] == ["/api/v1/tasks/{id}"]


def test_repair_payload_from_fastapi_and_nestjs_validation_errors() -> None:
    # FastAPI/Pydantic enum + extra_forbidden
    repaired = repair_payload_from_error(
        {"entryType": "bad", "extra_field": 1},
        {
            "detail": [
                {"loc": ["body", "entryType"], "msg": "Input should be 'breakfast', 'lunch' or 'dinner'", "type": "enum"},
                {"loc": ["body", "extra_field"], "msg": "Extra inputs are not permitted", "type": "extra_forbidden"},
            ]
        },
        schema=None,
        seed_pool=None,
        owner="alice",
        seed="s1",
    )
    assert repaired == {"entryType": "breakfast"}

    # NestJS class-validator
    repaired2 = repair_payload_from_error(
        {"role": "invalid", "bogus": True},
        {
            "message": [
                "role must be one of the following values: 'editor', 'viewer'",
                "property bogus should not exist",
            ]
        },
        schema=None,
        seed_pool=None,
        owner="alice",
        seed="s2",
    )
    assert repaired2 == {"role": "editor"}
