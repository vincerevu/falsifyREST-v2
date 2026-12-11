"""Fresh fixture provisioning, state/membership mutations, and guaranteed cleanup."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from falsifyrest.grounding.acquisition import extract_resource_id, find_item_operation
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Operation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec, generate_multipart, generate_payload

_STRIP_CLONE_KEYS = frozenset(
    {"id", "uuid", "_id", "createdat", "created_at", "updatedat", "updated_at", "creatorid", "ownerid"}
)


@dataclass
class ProvisionedFixture:
    """A newly created disposable object that must be cleaned up after testing."""

    resource: Resource
    cleaned_up: bool = False


def _clone_seed_body_for_create(
    seed_body: dict[str, Any],
    *,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a sanitized payload from an observed valid resource body (strips read-only IDs)."""
    source = seed_body.get("data") if isinstance(seed_body.get("data"), dict) else seed_body
    cloned: dict[str, Any] = {}
    for k, v in source.items():
        if k.lower() in _STRIP_CLONE_KEYS or v is None:
            continue
        if isinstance(v, (str, int, float, bool)):
            cloned[k] = v
    if overrides:
        cloned.update(overrides)
    return cloned


class FixtureManager:
    """Creates fresh server fixtures (JSON or multipart) for WRITE/DELETE/STATE/LIFECYCLE tests."""

    def __init__(self, *, client: HTTPClient, openapi: OpenAPISpec) -> None:
        self.client = client
        self.openapi = openapi
        self._seq = 0
        self._seed_templates: dict[str, dict[str, Any]] = {}

    def register_seed_template(self, collection_path: str, body: dict[str, Any]) -> None:
        """Remember an observed valid resource body as a 400/422 fallback template for ``collection_path``."""
        if collection_path and isinstance(body, dict) and body:
            self._seed_templates.setdefault(collection_path.rstrip("/"), dict(body))

    def _next_id(self, label: str) -> str:
        self._seq += 1
        return f"fx:{label}:{self._seq}"

    def _send_create(
        self,
        *,
        owner: str,
        collection_path: str,
        post_op: Operation,
        seed: str,
        overrides: dict[str, Any] | None,
    ) -> Observation | None:
        is_multipart = "multipart/form-data" in post_op.request_media_type.lower()
        try:
            if is_multipart:
                form_data, files = generate_multipart(post_op.request_schema, seed=seed)
                if overrides:
                    for k, v in overrides.items():
                        form_data[k] = str(v)
                return self.client.send(
                    Probe(
                        self._next_id("create"),
                        owner,
                        "POST",
                        collection_path,
                        body=form_data or None,
                        files=files,
                        tag="fixture_create",
                    )
                )
            payload = generate_payload(
                post_op.request_schema,
                overrides=overrides,
                seed=seed,
                required_only=True,
            )
            obs = self.client.send(
                Probe(self._next_id("create"), owner, "POST", collection_path, body=payload, tag="fixture_create")
            )
            # Validation-aware fallback: if schema-generated JSON fails with 400/422, retry once
            # using a sanitized clone of an observed real resource body from the same collection.
            if obs.status_code in (400, 422) and self.client.budget.can_afford(1):
                template = self._seed_templates.get(collection_path.rstrip("/"))
                if template:
                    fallback_body = _clone_seed_body_for_create(template, overrides=overrides)
                    if fallback_body:
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_retry"),
                                owner,
                                "POST",
                                collection_path,
                                body=fallback_body,
                                tag="fixture_create",
                            )
                        )
            return obs
        except ProtectedOperationError:
            return None

    def create_fixture(
        self,
        *,
        owner: str,
        collection_path: str,
        overrides: dict[str, Any] | None = None,
        parent_id: str | None = None,
        parent_path: str | None = None,
    ) -> ProvisionedFixture | None:
        """Create one fresh resource as ``owner`` via ``POST <collection_path>``."""
        post_op = self.openapi.match_path("POST", collection_path)
        item_op = find_item_operation(self.openapi, post_op.path if post_op else collection_path)
        if post_op is None or item_op is None:
            return None
        if not self.client.budget.can_afford(2):
            return None

        seed = f"fx_{owner}_{self._seq + 1}"
        create_obs = self._send_create(
            owner=owner,
            collection_path=collection_path,
            post_op=post_op,
            seed=seed,
            overrides=overrides,
        )
        if create_obs is None or not create_obs.is_2xx or not isinstance(create_obs.body_json, dict):
            return None

        rid = extract_resource_id(create_obs.body_json)
        if not rid:
            return None

        item_path = f"{collection_path.rstrip('/')}/{rid}"
        owner_actor = self.client.actors.get(owner)
        res = Resource(
            resource_id=rid,
            owner=owner,
            operation_path=item_op.path,
            item_path=item_path,
            collection_path=collection_path,
            parent_id=parent_id,
            parent_path=parent_path,
            tenant=owner_actor.tenant if owner_actor else None,
            body=create_obs.body_json,
        )
        return ProvisionedFixture(resource=res)

    def mutate_fixture(
        self,
        fixture: ProvisionedFixture,
        *,
        actor: str,
        changes: dict[str, Any],
        method: str | None = None,
        tag: str = "fixture_state",
    ) -> Observation | None:
        """Apply ``changes`` to ``fixture`` via PATCH (preferred) or PUT, with 400/422 merged-body retry."""
        chosen_method = method.upper() if method else None
        if chosen_method is None:
            if self.openapi.match_path("PATCH", fixture.resource.item_path) is not None:
                chosen_method = "PATCH"
            elif self.openapi.match_path("PUT", fixture.resource.item_path) is not None:
                chosen_method = "PUT"
            else:
                return None

        base_body = _clone_seed_body_for_create(fixture.resource.body) if isinstance(fixture.resource.body, dict) else {}
        body = {**base_body, **changes} if chosen_method == "PUT" else dict(changes)

        try:
            obs = self.client.send(
                Probe(self._next_id("mutate"), actor, chosen_method, fixture.resource.item_path, body=body, tag=tag)
            )
            # If partial PATCH is rejected with 400/422, retry once with the merged writable body.
            if (
                chosen_method == "PATCH"
                and obs.status_code in (400, 422)
                and base_body
                and self.client.budget.can_afford(1)
            ):
                merged = {**base_body, **changes}
                if merged != body:
                    obs = self.client.send(
                        Probe(
                            self._next_id("mutate_retry"),
                            actor,
                            chosen_method,
                            fixture.resource.item_path,
                            body=merged,
                            tag=tag,
                        )
                    )
            return obs
        except ProtectedOperationError:
            return None

    def cleanup(self, fixture: ProvisionedFixture) -> bool:
        """Delete a provisioned fixture as its owner. Returns True if gone or already deleted."""
        if fixture.cleaned_up:
            return True
        if self.openapi.match_path("DELETE", fixture.resource.item_path) is None:
            return False
        if not self.client.budget.can_afford(1):
            return False
        try:
            obs = self.client.send(
                Probe(self._next_id("cleanup"), fixture.resource.owner, "DELETE", fixture.resource.item_path, tag="cleanup")
            )
        except ProtectedOperationError:
            return False
        if obs.is_2xx or obs.is_not_found:
            fixture.cleaned_up = True
            return True
        return False

    @contextmanager
    def managed_fixture(
        self,
        *,
        owner: str,
        collection_path: str,
        overrides: dict[str, Any] | None = None,
        parent_id: str | None = None,
        parent_path: str | None = None,
    ) -> Iterator[ProvisionedFixture | None]:
        """Context manager guaranteeing fixture cleanup even if an experiment fails."""
        fx = self.create_fixture(
            owner=owner,
            collection_path=collection_path,
            overrides=overrides,
            parent_id=parent_id,
            parent_path=parent_path,
        )
        try:
            yield fx
        finally:
            if fx is not None and not fx.cleaned_up:
                self.cleanup(fx)
