"""Collection chaining: bind every still-unseeded route template by walking its path from the root.

``/a/{x}/b/{y}`` needs a real ``x`` and a real ``y`` of that ``x``. The chain lists ``/a`` for ``x``, lists
``/a/<x>/b`` for ``y``, then reads the resulting path. Unlike the nested harvest it needs neither a seed of the
parent template (an item route may not exist, or its seed may have been unreadable) nor a child collection with an
item route: every level only needs a listing, a spec-declared value (``enum``, ``default``, ``example``), or a value
seen in some response under the same field name. Listings are read once per (actor, path) and remembered.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.query_binding import bind_required_query, required_query_params
from falsifyrest.grounding.routes import (
    extract_listing_items,
    extract_param_value,
    extract_resource_id,
    fill_path,
)
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import ValueIndex, param_candidates
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Operation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

MAX_PARAMS = 6
MAX_ACTORS_PER_TEMPLATE = 3
MAX_VALUES_PER_LISTING = 3


def _is_param(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}")


@dataclass
class ChainStats:
    """What one chaining pass did, for the manifest."""

    templates_tried: int = 0
    templates_bound: int = 0
    requests: int = 0
    bound: list[str] = field(default_factory=list)


class _Chainer:
    def __init__(
        self,
        client: HTTPClient,
        openapi: OpenAPISpec,
        pool: SeedPool,
        queries: QueryCarrier,
        index: ValueIndex,
        next_probe_id: Any,
    ) -> None:
        self.client = client
        self.openapi = openapi
        self.pool = pool
        self.queries = queries
        self.index = index
        self.next_probe_id = next_probe_id
        self._listings: dict[tuple[str, str, str], list[str]] = {}

    def _listing_values(self, actor: str, concrete: str, pname: str, prefixes: tuple[str, ...]) -> list[str]:
        """Values of ``pname`` among the items listed at ``concrete`` (memoized per actor)."""
        key = (actor, concrete, pname)
        if key in self._listings:
            return self._listings[key]
        self._listings[key] = []
        op = self.openapi.match_path("GET", concrete)
        if op is None or op.path_params and "{" in concrete or not self.client.budget.can_afford(1):
            return []
        query = self.queries.queries_for(op.key, actor)
        try:
            obs = self.client.send(Probe(self.next_probe_id("chain"), actor, "GET", concrete, query=query, tag="acquisition"))
            if obs.status_code in (400, 422) and not query and required_query_params(op) and bind_required_query(
                client=self.client, openapi=self.openapi, op=op, concrete_path=concrete, actor=actor,
                queries=self.queries, index=self.index, next_probe_id=self.next_probe_id, pool=self.pool,
            ):
                obs = self.client.ledger[-1]
        except ProtectedOperationError:
            return []
        if not obs.is_2xx or not obs.is_json or obs.is_html:
            return []
        out: list[str] = []
        for item in extract_listing_items(obs.body_json):
            val = extract_param_value(item, pname, strip_prefixes=prefixes)
            if val and val not in out:
                out.append(val)
                self.pool.record_container_id(concrete, actor, val)
                if len(out) >= MAX_VALUES_PER_LISTING:
                    break
        self._listings[key] = out
        return out

    def resolve(self, op: Operation, actor: str) -> list[str] | None:
        """Concrete paths for ``op`` (best first, at most two) walking its parameters from the root, or None."""
        segs = [s for s in op.path.strip("/").split("/") if s]
        param_idx = [i for i, s in enumerate(segs) if _is_param(s)]
        if not param_idx:
            return None
        values: dict[str, str] = {}
        last_options: list[str] = []
        for i in param_idx:
            pname = segs[i][1:-1]
            coll_concrete = "/" + "/".join(fill_path(s, values) for s in segs[:i])
            options = self._listing_values(actor, coll_concrete, pname, tuple(values.values())) if i > 0 else []
            if not options:
                options = param_candidates(self.openapi, op, "path", pname, self.index, limit=3)
            if not options:
                return None
            values[pname] = options[0]
            if i == param_idx[-1]:
                last_options = options[:2]
        last = segs[param_idx[-1]][1:-1]
        paths = [fill_path(op.path, {**values, last: opt}) for opt in last_options]
        return [p for p in paths if "{" not in p]


def _is_leaf_of_unreadable_parent(openapi: OpenAPISpec, op: Operation) -> bool:
    """A static-ending route (``.../tasks/{id}/logs``) whose item template (``.../tasks/{id}``) has no GET."""
    segs = [s for s in op.path.strip("/").split("/") if s]
    if not segs or _is_param(segs[-1]):
        return False
    last_param = max((i for i, s in enumerate(segs) if _is_param(s)), default=-1)
    if last_param < 0:
        return False
    return openapi.get("GET", "/" + "/".join(segs[: last_param + 1])) is None


def harvest_chained_templates(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    queries: QueryCarrier,
    index: ValueIndex,
    next_probe_id: Any,
    priors: NamePriors | None = None,
    max_requests: int = 600,
) -> tuple[list[Resource], ChainStats]:
    """Seed each unseeded GET item route (and read-only leaf route) by chaining listings from the root."""
    name_priors = priors or NamePriors(enabled=True)
    stats = ChainStats()
    start = client.budget.used
    chainer = _Chainer(client, openapi, pool, queries, index, next_probe_id)
    owned: dict[str, int] = {}
    for res in pool.all_resources():
        owned[res.owner] = owned.get(res.owner, 0) + 1
    actors = sorted((a for a in client.actors.values() if not a.anonymous), key=lambda a: -owned.get(a.name, 0))
    targets = []
    for op in openapi.operations_by_method("GET"):
        n = len(op.path_params)
        if not 1 <= n <= MAX_PARAMS or pool.for_operation(op.path) or name_priors.is_self_identity_path(op.path):
            continue
        segs = [s for s in op.path.strip("/").split("/") if s]
        if _is_param(segs[-1]) or _is_leaf_of_unreadable_parent(openapi, op):
            targets.append(op)
    targets.sort(key=lambda o: (len(o.path_params), o.path))
    added: list[Resource] = []
    for op in targets:
        if client.budget.used - start >= max_requests or not client.budget.can_afford(3):
            break
        stats.templates_tried += 1
        index.feed_ledger(client.ledger)
        res = _bind_one(chainer, op, actors[:MAX_ACTORS_PER_TEMPLATE])
        if res is None:
            continue
        pool.add(res)
        added.append(res)
        stats.templates_bound += 1
        stats.bound.append(op.path)
    stats.requests = client.budget.used - start
    return added, stats


def _bind_one(chainer: _Chainer, op: Operation, actors: list[Any]) -> Resource | None:
    client = chainer.client
    for actor in actors:
        paths = chainer.resolve(op, actor.name)
        for concrete in paths or []:
            if not client.budget.can_afford(1):
                return None
            query = chainer.queries.queries_for(op.key, actor.name)
            try:
                obs = client.send(Probe(chainer.next_probe_id("chain_get"), actor.name, "GET", concrete, query=query, tag="acquisition"))
                if obs.status_code in (400, 422) and not query and required_query_params(op) and bind_required_query(
                    client=client, openapi=chainer.openapi, op=op, concrete_path=concrete, actor=actor.name,
                    queries=chainer.queries, index=chainer.index, next_probe_id=chainer.next_probe_id,
                    pool=chainer.pool,
                ):
                    obs = client.ledger[-1]
            except ProtectedOperationError:
                return None
            if not obs.is_2xx or not obs.is_json or obs.is_html:
                continue
            segs = [s for s in concrete.strip("/").split("/") if s]
            tpl = [s for s in op.path.strip("/").split("/") if s]
            pidx = [i for i, s in enumerate(tpl) if _is_param(s)]
            rid = segs[pidx[-1]]
            body = obs.body_json if isinstance(obs.body_json, dict) else {"items": obs.body_json}
            if tpl and _is_param(tpl[-1]):
                collection = "/" + "/".join(segs[:-1])
                chainer.pool.record_container_id(collection, actor.name, rid)
                alt = extract_resource_id(body)
                if alt and alt != rid:
                    chainer.pool.record_container_id(collection, actor.name, alt)
            else:
                collection = "/" + "/".join(segs[: pidx[-1]])
            parent_id = segs[pidx[-2]] if len(pidx) >= 2 else None
            parent_path = None
            if len(pidx) >= 2:
                cand = "/" + "/".join(segs[: pidx[-2] + 1])
                if chainer.openapi.match_path("GET", cand) is not None:
                    parent_path = cand
            return Resource(
                resource_id=rid,
                owner=actor.name,
                operation_path=op.path,
                item_path=concrete,
                collection_path=collection,
                parent_id=parent_id if parent_path else None,
                parent_path=parent_path,
                tenant=actor.tenant,
                body=body,
            )
    return None
