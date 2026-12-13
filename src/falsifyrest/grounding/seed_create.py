"""Seed ownership choice and seed creation when a collection is empty and the target is disposable."""
from __future__ import annotations

from typing import Any

from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.routes import extract_resource_id, fill_path
from falsifyrest.priors.vocabulary import OWNER_ENTRY_KEYS
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Operation,
    Probe,
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec, generate_multipart, generate_payload


def pick_best_owner_entry(
    entries: list[tuple[str, Resource]],
    identity_binder: IdentityBinder | None,
) -> Resource:
    """When multiple actors observe the same resource in a listing, prefer its verified owner."""
    if len(entries) == 1 or identity_binder is None:
        return entries[0][1]

    for actor_name, res in entries:
        ident = identity_binder.verify(actor_name)
        if ident is None or not isinstance(res.body, dict):
            continue
        for k, v in res.body.items():
            if k.lower() in OWNER_ENTRY_KEYS and str(v).strip() == ident.principal:
                return res
    return entries[0][1]


def try_create_seed(
    client: HTTPClient,
    openapi: OpenAPISpec,
    collection_path: str,
    item_op: Operation,
    owner: str,
    tenant: str | None,
    next_id: Any,
    query: dict[str, Any] | None = None,
) -> Resource | None:
    post_op = openapi.get("POST", collection_path) or openapi.get("PUT", collection_path)
    if post_op is None or not client.budget.can_afford(1):
        return None
    create_method = post_op.method.upper()
    seed = f"seed_{owner}"
    try:
        if "multipart/form-data" in post_op.request_media_type.lower():
            form_data, files = generate_multipart(post_op.request_schema, seed=seed)
            obs = client.send(
                Probe(
                    next_id("create"),
                    owner,
                    create_method,
                    collection_path,
                    query=dict(query or {}),
                    body=form_data or None,
                    files=files,
                    tag="acquisition_create",
                )
            )
        else:
            payload = generate_payload(post_op.request_schema, seed=seed, required_only=True)
            obs = client.send(
                Probe(
                    next_id("create"),
                    owner,
                    create_method,
                    collection_path,
                    query=dict(query or {}),
                    body=payload,
                    tag="acquisition_create",
                )
            )
    except ProtectedOperationError:
        return None
    if not obs.is_2xx or not isinstance(obs.body_json, dict):
        return None
    rid = extract_resource_id(obs.body_json)
    if not rid:
        return None
    item_path = fill_path(item_op.path, {item_op.path_params[-1]: rid})
    return Resource(
        resource_id=rid,
        owner=owner,
        operation_path=item_op.path,
        item_path=item_path,
        collection_path=collection_path,
        tenant=tenant,
        body=obs.body_json,
    )
