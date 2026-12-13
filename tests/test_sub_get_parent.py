"""A sub-read is tested on the owner's parent that has something under it."""
from __future__ import annotations

import httpx

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.stages.sub_get_parent import pick_nonempty_parent
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, Resource


def _handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/projects/11/webhooks":
        return httpx.Response(200, json=[{"id": 4, "target_url": "https://hooks.example.test/studio"}])
    return httpx.Response(200, json=[])


def test_empty_first_parent_is_skipped() -> None:
    pool = SeedPool()
    inbox = Resource("1", "alice", "/projects/{id}", "/projects/1", "/projects")
    studio = Resource("11", "alice", "/projects/{id}", "/projects/11", "/projects")
    pool.add(inbox)
    pool.add(studio)
    chosen: dict[tuple[str, str], Resource] = {}
    with HTTPClient(base_url="http://lab", actors=[Actor(name="alice")], budget=RequestBudget(20),
                    deadline=Deadline(60), transport=httpx.MockTransport(_handler)) as client:
        kwargs = dict(client=client, pool=pool, queries=QueryCarrier(), resource=inbox,
                      sub_key="GET /projects/{id}/webhooks", sub_tail="webhooks", trailing_slash=False, chosen=chosen)
        assert pick_nonempty_parent(**kwargs) == studio  # type: ignore[arg-type]
        used = client.budget.used
        assert pick_nonempty_parent(**kwargs) == studio  # type: ignore[arg-type]
        assert client.budget.used == used
