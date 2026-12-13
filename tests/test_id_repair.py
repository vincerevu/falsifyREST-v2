"""Seeds re-addressed by another identifier field when their route does not take the id."""
from __future__ import annotations

import httpx

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.id_repair import repair_alternate_identifiers
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, Resource


def _handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/p/1/shares/HASHAAAA":
        return httpx.Response(200, json={"id": 1, "hash": "HASHAAAA"})
    return httpx.Response(404, json={"message": "The project share does not exist."})


def test_share_routes_addressed_by_hash() -> None:
    pool = SeedPool()
    for i, h in ((1, "HASHAAAA"), (2, "HASHBBBB")):
        pool.add(Resource(str(i), "alice", "/p/{project}/shares/{share}", f"/p/1/shares/{i}", "/p/1/shares",
                          body={"id": i, "hash": h, "name": "Studio read-only snapshot"}))
    seq = iter(range(1000))
    with HTTPClient(
        base_url="http://lab",
        actors=[Actor(name="alice")],
        budget=RequestBudget(50),
        deadline=Deadline(60),
        transport=httpx.MockTransport(_handler),
    ) as client:
        n = repair_alternate_identifiers(client=client, pool=pool, queries=QueryCarrier(), next_probe_id=lambda t: f"{t}:{next(seq)}")
    assert n == 2
    assert [r.item_path for r in pool.all_resources()] == ["/p/1/shares/HASHAAAA", "/p/1/shares/HASHBBBB"]
