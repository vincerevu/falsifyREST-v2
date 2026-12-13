"""Seed ownership choice and seed creation when a collection is empty and the target is disposable."""
from __future__ import annotations

from typing import Any

from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.routes import extract_resource_id, fill_path
from falsifyrest.priors.vocabulary import ADMIN_ROLE_WORDS, CALLER_OWNER_ROLE_VALUES, OWNER_ENTRY_KEYS
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Actor,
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
    by_role = _caller_relative_owner(entries, identity_binder)
    return by_role if by_role is not None else entries[0][1]


def _caller_relative_owner(entries: list[tuple[str, Resource]], identity_binder: IdentityBinder) -> Resource | None:
    """The entry whose caller-relative role field says owner or creator, when that field differs by caller.

    Some APIs report the caller's own role on each object (``project_role: creator`` for one actor,
    ``editor`` or ``viewer`` for the others). A key whose value varies across observers and names an
    owner role for some of them marks those observers as owners; a non-admin owner is preferred, because
    an administrator is reported as owner of everything.
    """
    bodies = [(name, res, res.body) for name, res in entries if isinstance(res.body, dict)]
    keys = {k for _, _, body in bodies for k, v in body.items() if isinstance(v, str)}
    for key in sorted(keys):
        values = {str(body.get(key, "")).strip().lower() for _, _, body in bodies}
        if len(values) < 2:
            continue
        owners = [(n, r) for n, r, body in bodies if str(body.get(key, "")).strip().lower() in CALLER_OWNER_ROLE_VALUES]
        if not owners:
            continue
        actors = identity_binder.client.actors
        non_admin = [r for n, r in owners if n in actors and not _is_admin(actors[n], identity_binder)]
        return non_admin[0] if non_admin else owners[0][1]
    return None


def _is_admin(actor: Actor, identity_binder: IdentityBinder) -> bool:
    ident = identity_binder.verify(actor.name)
    roles = (actor.role, ident.server_role if ident is not None and ident.server_role else "")
    return any(w in role.lower() for role in roles for w in ADMIN_ROLE_WORDS)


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
