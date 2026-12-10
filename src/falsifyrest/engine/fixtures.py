"""Fresh fixture provisioning, state/membership mutations, and guaranteed cleanup."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from falsifyrest.grounding.acquisition import extract_resource_id, find_item_operation
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload


@dataclass
class ProvisionedFixture:
    """A newly created disposable object that must be cleaned up after testing."""

    resource: Resource
    cleaned_up: bool = False


class FixtureManager:
    """Creates fresh server fixtures for WRITE/DELETE/STATE/LIFECYCLE tests and guarantees cleanup."""

    def __init__(self, *, client: HTTPClient, openapi: OpenAPISpec) -> None:
        self.client = client
        self.openapi = openapi
        self._seq = 0

    def _next_id(self, label: str) -> str:
        self._seq += 1
        return f"fx:{label}:{self._seq}"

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

        payload = generate_payload(post_op.request_schema, overrides=overrides, seed=f"fx_{owner}_{self._seq + 1}")
        try:
            create_obs = self.client.send(
                Probe(self._next_id("create"), owner, "POST", collection_path, body=payload, tag="fixture_create")
            )
        except ProtectedOperationError:
            return None
        if not create_obs.is_2xx or not isinstance(create_obs.body_json, dict):
            return None

        rid = extract_resource_id(create_obs.body_json)
        if not rid:
            return None

        # Build concrete item_path using collection_path + /<rid>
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
        """Apply ``changes`` to ``fixture`` via PATCH (preferred) or PUT."""
        chosen_method = method.upper() if method else None
        if chosen_method is None:
            if self.openapi.match_path("PATCH", fixture.resource.item_path) is not None:
                chosen_method = "PATCH"
            elif self.openapi.match_path("PUT", fixture.resource.item_path) is not None:
                chosen_method = "PUT"
            else:
                return None

        # For PUT, merge into the current resource body so required fields are preserved.
        body: dict[str, Any]
        if chosen_method == "PUT":
            body = {**fixture.resource.body, **changes}
            body.pop("id", None)
        else:
            body = dict(changes)

        try:
            return self.client.send(
                Probe(self._next_id("mutate"), actor, chosen_method, fixture.resource.item_path, body=body, tag=tag)
            )
        except ProtectedOperationError:
            return None

    def cleanup(self, fixture: ProvisionedFixture) -> bool:
        """Delete a provisioned fixture as its owner. Returns True if gone or already deleted."""
        if fixture.cleaned_up:
            return True
        if self.openapi.match_path("DELETE", fixture.resource.item_path) is None:
            # Target spec offers no DELETE route; cannot confirm cleanup.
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
