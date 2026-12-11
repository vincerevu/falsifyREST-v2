"""Fresh fixture provisioning, state/membership mutations, and guaranteed cleanup."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.acquisition import extract_resource_id, find_item_operation
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Operation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec, generate_multipart, generate_payload

_STRIP_CLONE_KEYS = frozenset(
    {"id", "uuid", "_id", "createdat", "created_at", "updatedat", "updated_at", "creatorid", "ownerid"}
)
_SKIP_FK_KEYS = frozenset(
    {"id", "uuid", "_id", "creatorid", "creator_id", "ownerid", "owner_id", "userid", "user_id", "authorid", "author_id"}
)


def _coerce_fk_value(raw_id: str, prop_schema: dict[str, Any] | None) -> Any:
    schema_type = str((prop_schema or {}).get("type", "")).lower()
    if schema_type in ("integer", "number"):
        try:
            return int(raw_id)
        except ValueError:
            return raw_id
    return str(raw_id)


def _is_fk_field(field_name: str, prop_schema: dict[str, Any] | None, known_stems: set[str]) -> bool:
    low = field_name.lower()
    if low in _SKIP_FK_KEYS:
        return False
    if low.endswith(("_id", "_uuid")) or (len(field_name) > 2 and field_name.endswith(("Id", "Uuid"))):
        return True
    schema_type = str((prop_schema or {}).get("type", "")).lower()
    if schema_type in ("integer", "number") and normalize_stem(field_name) in known_stems:
        return True
    return False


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

    def __init__(
        self,
        *,
        client: HTTPClient,
        openapi: OpenAPISpec,
        seed_pool: SeedPool | None = None,
        queries: QueryCarrier | None = None,
    ) -> None:
        self.client = client
        self.openapi = openapi
        self.seed_pool = seed_pool
        self.queries = queries
        self._seq = 0
        self._seed_templates: dict[str, dict[str, Any]] = {}
        self._param_producers: dict[tuple[str, str], list[str]] = {}
        self._sample_payloads: dict[str, dict[str, Any]] = {}

    def register_seed_template(self, collection_path: str, body: dict[str, Any]) -> None:
        """Remember an observed valid resource body as a 400/422 fallback template for ``collection_path``."""
        if collection_path and isinstance(body, dict) and body:
            self._seed_templates.setdefault(collection_path.rstrip("/"), dict(body))

    def register_param_producers(self, producers: list[Any]) -> None:
        """Register validated ``(consumer_op, param_name) -> producer_path`` edges for FK filling."""
        for edge in producers:
            if isinstance(edge, dict):
                pin = str(edge.get("param_in", "body") or "body").lower()
                cop = str(edge.get("consumer_op", "") or "").strip()
                pname = str(edge.get("param_name", "") or "").strip()
                ppath = str(edge.get("producer_path", "") or "").strip()
            else:
                pin = str(getattr(edge, "param_in", "body") or "body").lower()
                cop = str(getattr(edge, "consumer_op", "") or "").strip()
                pname = str(getattr(edge, "param_name", "") or "").strip()
                ppath = str(getattr(edge, "producer_path", "") or "").strip()
            if pin == "body" and cop and pname and ppath:
                self._param_producers.setdefault((cop, pname), []).append(ppath)

    def register_sample_payload(self, op_key: str, body: dict[str, Any]) -> None:
        """Register a spec-validated sample payload fallback for ``op_key``."""
        if op_key and isinstance(body, dict) and body:
            self._sample_payloads[op_key] = dict(body)

    def _fill_foreign_keys(
        self,
        op: Operation,
        owner: str,
        body: Any,
        overrides: dict[str, Any] | None = None,
    ) -> Any:
        """Populate foreign-key fields in ``body`` with real observed IDs from ``seed_pool``."""
        if not isinstance(body, dict):
            return body
        if self.seed_pool is None:
            return dict(body)
        filled = dict(body)
        override_keys = set(overrides.keys()) if overrides else set()
        props = (
            op.request_schema.get("properties", {})
            if isinstance(op.request_schema, dict) and isinstance(op.request_schema.get("properties"), dict)
            else {}
        )
        known_stems = set(self.seed_pool.stems().keys())

        for key in list(filled.keys()):
            if key in override_keys or key.lower() in _SKIP_FK_KEYS:
                continue
            prop_schema = props.get(key) if isinstance(props.get(key), dict) else None
            explicit_paths = self._param_producers.get((op.key, key), [])
            chosen_id: str | None = None
            if explicit_paths:
                for ppath in explicit_paths:
                    ids = self.seed_pool.ids_for_path(ppath, actor=owner) or self.seed_pool.ids_for_path(ppath)
                    if ids:
                        chosen_id = ids[0]
                        break
            elif _is_fk_field(key, prop_schema, known_stems):
                ids = self.seed_pool.ids_for_stem(key, actor=owner) or self.seed_pool.ids_for_stem(key)
                if ids:
                    chosen_id = ids[0]
            if chosen_id is not None:
                filled[key] = _coerce_fk_value(chosen_id, prop_schema)
        return filled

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
        query = self.queries.queries_for(post_op.key, owner) if self.queries is not None else {}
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
                        query=query,
                        body=form_data or None,
                        files=files,
                        tag="fixture_create",
                    )
                )
            base_payload = generate_payload(
                post_op.request_schema,
                overrides=overrides,
                seed=seed,
                required_only=True,
            )
            payload = self._fill_foreign_keys(post_op, owner, base_payload, overrides=overrides)
            obs = self.client.send(
                Probe(
                    self._next_id("create"),
                    owner,
                    "POST",
                    collection_path,
                    query=query,
                    body=payload,
                    tag="fixture_create",
                )
            )
            # Validation-aware fallback 1: retry once using sanitized clone of observed seed + FK resolution.
            if obs.status_code in (400, 422) and self.client.budget.can_afford(1):
                template = self._seed_templates.get(collection_path.rstrip("/"))
                if template:
                    cloned = _clone_seed_body_for_create(template, overrides=overrides)
                    base_dict = base_payload if isinstance(base_payload, dict) else {}
                    fallback_body = self._fill_foreign_keys(
                        post_op,
                        owner,
                        {**base_dict, **cloned},
                        overrides=overrides,
                    )
                    if fallback_body and fallback_body != payload:
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_retry"),
                                owner,
                                "POST",
                                collection_path,
                                query=query,
                                body=fallback_body,
                                tag="fixture_create",
                            )
                        )
            # Validation-aware fallback 2: retry once using spec-validated sample payload + FK resolution.
            if obs.status_code in (400, 422) and self.client.budget.can_afford(1):
                sample = self._sample_payloads.get(post_op.key)
                if sample:
                    sample_body = dict(sample)
                    if overrides:
                        sample_body.update(overrides)
                    sample_body = self._fill_foreign_keys(post_op, owner, sample_body, overrides=overrides)
                    if sample_body and sample_body != payload:
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_sample"),
                                owner,
                                "POST",
                                collection_path,
                                query=query,
                                body=sample_body,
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

        op = self.openapi.match_path(chosen_method, fixture.resource.item_path)
        if op is None:
            return None
        query = self.queries.queries_for(op.key, actor) if self.queries is not None else {}

        base_body = _clone_seed_body_for_create(fixture.resource.body) if isinstance(fixture.resource.body, dict) else {}
        body = {**base_body, **changes} if chosen_method == "PUT" else dict(changes)

        try:
            obs = self.client.send(
                Probe(
                    self._next_id("mutate"),
                    actor,
                    chosen_method,
                    fixture.resource.item_path,
                    query=query,
                    body=body,
                    tag=tag,
                )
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
                            query=query,
                            body=merged,
                            tag=tag,
                        )
                    )
            # If still 400/422, retry once with an observed valid scalar value for mutated field(s).
            if (
                obs.status_code in (400, 422)
                and self.seed_pool is not None
                and fixture.resource.collection_path
                and self.client.budget.can_afford(1)
            ):
                alt_changes: dict[str, Any] = {}
                for k, failed_val in changes.items():
                    cur_val = base_body.get(k)
                    observed_vals = self.seed_pool.observed_field_values(fixture.resource.collection_path, k)
                    replacement = next((v for v in observed_vals if v != cur_val and v != failed_val), None)
                    alt_changes[k] = replacement if replacement is not None else failed_val
                if alt_changes != changes:
                    alt_body = {**base_body, **alt_changes} if (chosen_method == "PUT" or base_body) else alt_changes
                    obs = self.client.send(
                        Probe(
                            self._next_id("mutate_obsval"),
                            actor,
                            chosen_method,
                            fixture.resource.item_path,
                            query=query,
                            body=alt_body,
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
        del_op = self.openapi.match_path("DELETE", fixture.resource.item_path)
        if del_op is None:
            return False
        if not self.client.budget.can_afford(1):
            return False
        query = self.queries.queries_for(del_op.key, fixture.resource.owner) if self.queries is not None else {}
        try:
            obs = self.client.send(
                Probe(
                    self._next_id("cleanup"),
                    fixture.resource.owner,
                    "DELETE",
                    fixture.resource.item_path,
                    query=query,
                    tag="cleanup",
                )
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
