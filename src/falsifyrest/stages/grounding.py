"""Stage 2: identity binding, seed harvesting and the single structural-graph LLM proposal."""
from __future__ import annotations

from typing import Any

from falsifyrest.config import RunConfig
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grid.axes import (
    DeclaredChannel,
    LifecycleGrantPair,
)
from falsifyrest.grounding.acquisition import acquire_live_seeds
from falsifyrest.grounding.harvest_embedded import harvest_embedded_children
from falsifyrest.grounding.harvest_query import harvest_query_scoped_collections
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.llm_proposer import LLMProposer, discover_lifecycle_pairs_from_spec
from falsifyrest.grounding.routes import find_item_operation
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.grounding.trace import acquire_from_trace
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.openapi import OpenAPISpec


def stage_grounding(
    *,
    config: RunConfig,
    client: HTTPClient,
    openapi: OpenAPISpec,
    identity: IdentityBinder,
    pool: SeedPool,
    queries: QueryCarrier,
    fixtures: FixtureManager,
    priors: NamePriors,
    llm: LLMProposer,
) -> tuple[dict[str, Any], list[DeclaredChannel], dict[str, LifecycleGrantPair]]:
    """Stage 2: Identity binding, seed + embedded child harvesting, and 1-call LLM structural graph proposals."""
    verified_identities = identity.bootstrap()
    if config.target.trace_path and config.target.trace_path.is_file():
        acquire_from_trace(
            trace_path=config.target.trace_path,
            openapi=openapi,
            seed_pool=pool,
            queries=queries,
            tenants={a.name: a.tenant for a in config.actors},
        )
    acquire_live_seeds(
        client=client,
        openapi=openapi,
        identity_binder=identity,
        seed_pool=pool,
        queries=queries,
        priors=priors,
        disposable=config.target.disposable,
        deep=config.grid.deep_grounding,
        deep_request_cap=int(config.budget.max_requests * 0.1),
        seed_value_binding=bool(getattr(config.grid, "seed_value_binding", False)),
    )
    harvest_embedded_children(
        client=client,
        openapi=openapi,
        seed_pool=pool,
        queries=queries,
        priors=priors,
    )

    stems_map = pool.stems()
    seeded_collections = sorted({p for paths in stems_map.values() for p in paths})
    empty_collections: list[str] = []
    existing_edges: list[dict[str, str]] = []
    for op in openapi.operations_by_method("GET"):
        if op.path_params:
            continue
        item_op = find_item_operation(openapi, op.path)
        if item_op is not None and not pool.for_operation(item_op.path):
            empty_collections.append(op.path)
        for qp in op.query_params:
            qname = str(qp.get("name", ""))
            qstem = normalize_stem(qname)
            if qstem in stems_map:
                existing_edges.append({"consumer_op": op.key, "param_name": qname, "producer_path": stems_map[qstem][0]})

    proposals = llm.propose_from_structural_graph(
        openapi,
        seeded_collections=seeded_collections,
        empty_collections=empty_collections,
        existing_edges=existing_edges,
    )
    if proposals.param_producers:
        fixtures.register_param_producers(proposals.param_producers)
        if any(p.param_in == "query" for p in proposals.param_producers) and empty_collections:
            added = harvest_query_scoped_collections(
                client=client,
                openapi=openapi,
                seed_pool=pool,
                queries=queries,
                identity_binder=identity,
                priors=priors,
                param_producers=proposals.param_producers,
                disposable=config.target.disposable,
            )
            if added > 0:
                harvest_embedded_children(
                    client=client,
                    openapi=openapi,
                    seed_pool=pool,
                    queries=queries,
                    priors=priors,
                )
    for op_key, sample_body in proposals.sample_payloads.items():
        fixtures.register_sample_payload(op_key, sample_body)
    if proposals.value_dictionary:
        fixtures.register_value_dictionary(proposals.value_dictionary)
    if config.llm.enabled:
        fixtures.set_llm_repair(llm.repair_payload_from_422)

    for res in pool.all_resources():
        if res.collection_path and isinstance(res.body, dict):
            fixtures.register_seed_template(res.collection_path, res.body)

    lifecycle_pairs = discover_lifecycle_pairs_from_spec(openapi, priors=priors)
    return verified_identities, proposals.declared_channels, lifecycle_pairs
