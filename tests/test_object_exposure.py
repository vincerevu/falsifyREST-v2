"""Refused-object exposure: refused by id, returned by another read to the same tester."""
from __future__ import annotations

import json

from falsifyrest.global_oracles.object_exposure import analyze_object_exposure
from falsifyrest.substrate.models import Actor, Observation, Probe, Resource

ACTORS = {n: Actor(name=n) for n in ("alice", "bob")}
TASK = Resource("7", "alice", "/tasks/{id}", "/tasks/7", "/tasks")
BODY = {"id": 7, "title": "Quarterly payroll review", "description": "Contains salary bands"}


def _obs(actor: str, path: str, status: int, body: object, op: str) -> Observation:
    return Observation(
        probe=Probe(f"{actor}:{path}", actor, "GET", path),
        status_code=status,
        body_text=json.dumps(body),
        body_json=body,
        content_type="application/json",
        operation_key=op,
    )


def _ledger(embedded: dict) -> list[Observation]:
    other = {"id": 9, "title": "Bob task", "related": [embedded]}
    return [
        _obs("alice", "/tasks/7", 200, BODY, "GET /tasks/{id}"),
        _obs("bob", "/tasks/7", 403, {"message": "forbidden"}, "GET /tasks/{id}"),
        _obs("bob", "/tasks/7", 403, {"message": "forbidden"}, "GET /tasks/{id}"),
        _obs("bob", "/tasks/9", 200, other, "GET /tasks/{id}"),
        _obs("bob", "/search", 200, [other], "GET /search"),
        _obs("bob", "/search", 200, [other], "GET /search"),
    ]


def test_refused_object_returned_by_another_read_is_reported() -> None:
    events = analyze_object_exposure(observations=_ledger(BODY), actors=ACTORS, seeds=[TASK])
    assert [(e.operation, e.tester, e.resource.item_path) for e in events] == [("GET /search", "bob", "/tasks/7")]
    assert events[0].anchor.statuses == (403, 403)


def test_id_only_stub_or_same_operation_is_not_exposure() -> None:
    stub = {"id": 7, "title": "x"}
    assert analyze_object_exposure(observations=_ledger(stub), actors=ACTORS, seeds=[TASK]) == []


def test_function_scoped_refusal_is_not_object_scope() -> None:
    """A route refused to the tester for every object (an admin function) proves nothing about the object."""
    admin_route = Resource("7", "alice", "/admin/tasks/{id}", "/admin/tasks/7", "/admin/tasks")
    ledger = [
        _obs("alice", "/admin/tasks/7", 200, BODY, "GET /admin/tasks/{id}"),
        _obs("bob", "/admin/tasks/7", 403, {"message": "admins only"}, "GET /admin/tasks/{id}"),
        _obs("bob", "/admin/tasks/7", 403, {"message": "admins only"}, "GET /admin/tasks/{id}"),
        _obs("bob", "/search", 200, [BODY], "GET /search"),
        _obs("bob", "/search", 200, [BODY], "GET /search"),
    ]
    assert analyze_object_exposure(observations=ledger, actors=ACTORS, seeds=[admin_route]) == []
