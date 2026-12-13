"""Fresh fixture provisioning, state/membership mutations, and guaranteed cleanup."""
from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.acquisition import extract_resource_id, find_item_operation
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    Observation,
    Operation,
    Probe,
    Resource,
    is_soft_error_obs,
    unwrap_object,
)
from falsifyrest.substrate.openapi import (
    OpenAPISpec,
    generate_multipart,
    generate_payload,
    match_trailing_slash,
)

_STRIP_CLONE_KEYS = frozenset(
    {"id", "uuid", "_id", "createdat", "created_at", "updatedat", "updated_at", "creatorid", "ownerid"}
)
_SKIP_FK_KEYS = frozenset(
    {"id", "uuid", "_id", "creatorid", "creator_id", "ownerid", "owner_id", "userid", "user_id", "authorid", "author_id"}
)


def _coerce_fk_value(raw_id: str, prop_schema: dict[str, Any] | None) -> Any:
    schema_type = str((prop_schema or {}).get("type", "")).lower()
    if schema_type == "string":
        return str(raw_id)
    if schema_type in ("integer", "number") or (not schema_type and raw_id.isdigit()):
        try:
            return int(raw_id)
        except ValueError:
            return raw_id
    return str(raw_id)


_UNIQUE_LIKE_KEYS: frozenset[str] = frozenset(
    {"slug", "email", "username", "serial", "asset_tag", "tag", "code", "key"}
)


def _is_fk_field(field_name: str, prop_schema: dict[str, Any] | None, known_stems: set[str]) -> bool:
    low = field_name.lower()
    if low in _SKIP_FK_KEYS:
        return False
    if low.endswith(("_id", "_uuid")) or (len(field_name) > 2 and field_name.endswith(("Id", "Uuid"))):
        return True
    schema_type = str((prop_schema or {}).get("type", "")).lower()
    return schema_type in ("integer", "number") and normalize_stem(field_name) in known_stems


@dataclass
class ProvisionedFixture:
    """A newly created disposable object that must be cleaned up after testing."""

    resource: Resource
    cleaned_up: bool = False


def _clone_seed_body_for_create(
    seed_body: dict[str, Any],
    *,
    overrides: dict[str, Any] | None = None,
    seed: str = "",
) -> dict[str, Any]:
    """Build a sanitized payload from an observed valid resource body (strips read-only IDs)."""
    source = unwrap_object(seed_body) or {}
    cloned: dict[str, Any] = {}
    for k, v in source.items():
        if k.lower() in _STRIP_CLONE_KEYS or v is None:
            continue
        if isinstance(v, (str, int, float, bool)):
            if seed and isinstance(v, str) and k.lower() in (_UNIQUE_LIKE_KEYS | {"name", "title"}):
                cloned[k] = f"{v[:32]}-{seed}" if k.lower() != "email" else f"{seed}@example.test"
            else:
                cloned[k] = v
        elif isinstance(v, list) and v and all(isinstance(x, (str, int, float, bool)) for x in v):
            cloned[k] = list(v[:3])
    if overrides:
        cloned.update(overrides)
    return cloned


_QUOTED_CHOICE_RE = re.compile(r"'([^']{1,40})'")
_NESTJS_FIELD_RE = re.compile(r"^(?:property\s+)?([A-Za-z0-9_.\-]+)\s+(must|should)\s+(.+)$", re.I)


def _repair_payload_from_error(
    payload: Any,
    error_body: Any,
    schema: dict[str, Any] | None,
    seed_pool: SeedPool | None,
    owner: str,
    seed: str,
) -> dict[str, Any] | None:
    """Repair a rejected 400/422 JSON payload using structured FastAPI/NestJS/DRF validation errors."""
    if not isinstance(payload, dict) or not isinstance(error_body, dict):
        return None
    repaired = dict(payload)
    changed = False
    props = (
        schema.get("properties", {})
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict)
        else {}
    )

    def _guess_value(fname: str, msg: str) -> Any:
        low_msg = msg.lower()
        choices = _QUOTED_CHOICE_RE.findall(msg)
        if choices and ("should be" in low_msg or "one of" in low_msg or "enum" in low_msg or "valid" in low_msg):
            return choices[0]
        if "uuid" in low_msg:
            if seed_pool is not None:
                ids = seed_pool.ids_for_stem(fname, actor=owner) or seed_pool.ids_for_stem(fname)
                if ids:
                    return ids[0]
            return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{fname}:{seed}"))
        if "date" in low_msg and "time" not in low_msg:
            return "2025-01-15"
        if "datetime" in low_msg or "iso" in low_msg:
            return "2025-01-15T12:00:00Z"
        if "email" in low_msg:
            return f"{seed}@example.test"
        if "url" in low_msg or "uri" in low_msg:
            return f"https://example.test/{seed}"
        if "int" in low_msg or "number" in low_msg:
            return 1
        if "bool" in low_msg:
            return False
        if "list" in low_msg or "array" in low_msg:
            return []
        prop_schema = props.get(fname) if isinstance(props.get(fname), dict) else None
        if prop_schema is not None:
            return generate_payload(prop_schema, seed=seed, required_only=True)
        return f"{fname}_{seed}"

    # 1. FastAPI / Pydantic: {"detail": [{"loc": ["body", "field"], "msg": "...", "type": "..."}]}
    detail = error_body.get("detail")
    if isinstance(detail, list):
        for err in detail:
            if not isinstance(err, dict):
                continue
            loc = err.get("loc")
            msg = str(err.get("msg", ""))
            etype = str(err.get("type", "")).lower()
            if not isinstance(loc, list) or not loc:
                continue
            fname = str(loc[-1])
            if fname in ("body", "query", "path"):
                continue
            if "extra_forbidden" in etype or "extra inputs are not permitted" in msg.lower():
                if fname in repaired:
                    repaired.pop(fname, None)
                    changed = True
            else:
                new_val = _guess_value(fname, msg)
                if repaired.get(fname) != new_val:
                    repaired[fname] = new_val
                    changed = True

    # 2. NestJS / class-validator: {"message": ["field must be ...", "property x should not exist"]}
    messages = error_body.get("message")
    if isinstance(messages, list):
        for raw_m in messages:
            if not isinstance(raw_m, str):
                continue
            m = _NESTJS_FIELD_RE.match(raw_m.strip())
            if not m:
                continue
            fname, _, rest = m.group(1), m.group(2), m.group(3)
            if "not exist" in rest.lower():
                if fname in repaired:
                    repaired.pop(fname, None)
                    changed = True
            else:
                new_val = _guess_value(fname, rest)
                if repaired.get(fname) != new_val:
                    repaired[fname] = new_val
                    changed = True

    # 3. DRF / field-map: {"field_name": ["This field is required."]}
    if not changed:
        for k, v in error_body.items():
            if k in ("detail", "message", "error", "statusCode", "code") or not isinstance(v, list) or not v:
                continue
            if isinstance(v[0], str):
                new_val = _guess_value(k, v[0])
                if repaired.get(k) != new_val:
                    repaired[k] = new_val
                    changed = True

    return repaired if changed else None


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
        self._value_dictionary: dict[str, Any] = {}
        self._llm_repair_fn: Any = None

    def register_value_dictionary(self, values: dict[str, Any]) -> None:
        """Register DeepREST-style domain value defaults for untyped/string schema fields."""
        for k, v in values.items():
            if isinstance(k, str) and k.strip() and isinstance(v, (str, int, float, bool)):
                self._value_dictionary[k.strip()] = v
                self._value_dictionary[k.strip().lower()] = v

    def set_llm_repair(self, fn: Any) -> None:
        """Register an AutoRestTest-style cached LLM 400/422 payload repair callback."""
        self._llm_repair_fn = fn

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
        collection_path: str | None = None,
    ) -> Any:
        """Populate foreign-key and untyped required fields in ``body`` with real observed values from ``seed_pool``."""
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
        col_for_lookup = collection_path or op.path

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
                chosen_id = ids[0] if ids else self.seed_pool.nested_field_id(col_for_lookup, key)
            if chosen_id is not None:
                filled[key] = _coerce_fk_value(chosen_id, prop_schema)
                continue
            # For untyped required fields with synthetic placeholders, prefer DeepREST LLM value dictionary
            # or an observed real scalar value.
            if (
                key.lower() not in _UNIQUE_LIKE_KEYS
                and isinstance(filled[key], str)
                and filled[key].endswith("-val")
            ):
                if key in self._value_dictionary:
                    filled[key] = self._value_dictionary[key]
                elif key.lower() in self._value_dictionary:
                    filled[key] = self._value_dictionary[key.lower()]
                else:
                    obs_vals = self.seed_pool.observed_field_values(col_for_lookup, key)
                    if obs_vals:
                        filled[key] = obs_vals[0]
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
        tag: str = "fixture_create",
        lookup_collection: str | None = None,
    ) -> Observation | None:
        is_multipart = "multipart/form-data" in post_op.request_media_type.lower()
        create_method = post_op.method.upper()
        query = self.queries.queries_for(post_op.key, owner) if self.queries is not None else {}
        col_lookup = lookup_collection or collection_path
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
                        create_method,
                        collection_path,
                        query=query,
                        body=form_data or None,
                        files=files,
                        tag=tag,
                    )
                )
            base_payload = generate_payload(
                post_op.request_schema,
                overrides=overrides,
                seed=seed,
                required_only=True,
            )
            payload = self._fill_foreign_keys(
                post_op, owner, base_payload, overrides=overrides, collection_path=col_lookup
            )
            obs = self.client.send(
                Probe(
                    self._next_id("create"),
                    owner,
                    create_method,
                    collection_path,
                    query=query,
                    body=payload,
                    tag=tag,
                )
            )
            # Validation-aware fallback 1: repair payload directly from 400/422 server validation error.
            if (obs.status_code in (400, 422) or is_soft_error_obs(obs)) and self.client.budget.can_afford(1):
                repaired = _repair_payload_from_error(
                    payload, obs.body_json, post_op.request_schema, self.seed_pool, owner, seed
                )
                if repaired:
                    repaired = self._fill_foreign_keys(
                        post_op, owner, repaired, overrides=overrides, collection_path=col_lookup
                    )
                    if repaired and repaired != payload:
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_repair"),
                                owner,
                                create_method,
                                collection_path,
                                query=query,
                                body=repaired,
                                tag=tag,
                            )
                        )
            # Validation-aware fallback 2: retry once using sanitized clone of observed seed + FK resolution.
            if (obs.status_code in (400, 422) or is_soft_error_obs(obs)) and self.client.budget.can_afford(1):
                template = self._seed_templates.get(col_lookup.rstrip("/"))
                if template:
                    cloned = _clone_seed_body_for_create(template, overrides=overrides, seed=seed)
                    base_dict = base_payload if isinstance(base_payload, dict) else {}
                    fallback_body = self._fill_foreign_keys(
                        post_op,
                        owner,
                        {**base_dict, **cloned},
                        overrides=overrides,
                        collection_path=col_lookup,
                    )
                    if fallback_body and fallback_body != payload:
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_retry"),
                                owner,
                                create_method,
                                collection_path,
                                query=query,
                                body=fallback_body,
                                tag=tag,
                            )
                        )
            # Validation-aware fallback 3: retry once using spec-validated sample payload + FK resolution.
            if (obs.status_code in (400, 422) or is_soft_error_obs(obs)) and self.client.budget.can_afford(1):
                sample = self._sample_payloads.get(post_op.key)
                if sample:
                    sample_body = dict(sample)
                    if overrides:
                        sample_body.update(overrides)
                    sample_body = self._fill_foreign_keys(
                        post_op, owner, sample_body, overrides=overrides, collection_path=col_lookup
                    )
                    if sample_body and sample_body != payload:
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_sample"),
                                owner,
                                create_method,
                                collection_path,
                                query=query,
                                body=sample_body,
                                tag=tag,
                            )
                        )
            # Validation-aware fallback 4: cached 1-retry LLM schema repair (AutoRestTest pattern).
            if (
                (obs.status_code in (400, 422) or is_soft_error_obs(obs))
                and self._llm_repair_fn is not None
                and isinstance(payload, dict)
                and self.client.budget.can_afford(1)
            ):
                llm_fixed = self._llm_repair_fn(
                    op_key=post_op.key,
                    schema=post_op.request_schema,
                    rejected_payload=payload,
                    error_body=obs.body_json,
                )
                if isinstance(llm_fixed, dict) and llm_fixed:
                    if overrides:
                        llm_fixed = {**llm_fixed, **overrides}
                    llm_fixed = self._fill_foreign_keys(
                        post_op, owner, llm_fixed, overrides=overrides, collection_path=col_lookup
                    )
                    if llm_fixed and llm_fixed != payload:
                        self._sample_payloads[post_op.key] = dict(llm_fixed)
                        obs = self.client.send(
                            Probe(
                                self._next_id("create_llm_repair"),
                                owner,
                                create_method,
                                collection_path,
                                query=query,
                                body=llm_fixed,
                                tag=tag,
                            )
                        )
            return obs
        except ProtectedOperationError:
            return None

    def _find_nested_create_path(self, collection_path: str, parent_path: str | None) -> tuple[Operation, str] | None:
        """If ``POST <collection_path>`` is absent, look for ``POST <parent_path>/<child_seg>`` matching stem."""
        if not parent_path:
            return None
        col_stem = normalize_stem(collection_path)
        if not col_stem:
            return None
        parent_op = self.openapi.match_path("GET", parent_path)
        if parent_op is None:
            return None
        prefix = parent_op.path.rstrip("/") + "/"
        for method in ("POST", "PUT"):
            for op in self.openapi.operations_by_method(method):
                if not op.path.startswith(prefix):
                    continue
                tail = op.path[len(prefix) :].strip("/")
                if not tail or "/" in tail or tail.startswith("{"):
                    continue
                t_stem = normalize_stem(tail)
                if t_stem == col_stem or col_stem.endswith(t_stem):
                    return op, match_trailing_slash(f"{parent_path.rstrip('/')}/{tail}", op.path)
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
        """Create one fresh resource as ``owner`` via ``POST``/``PUT <collection_path>`` (or ``/create`` / nested)."""
        post_op = self.openapi.match_path("POST", collection_path)
        post_target_path = collection_path
        if post_op is None:
            create_candidate = f"{collection_path.rstrip('/')}/create"
            create_op = self.openapi.match_path("POST", create_candidate)
            if create_op is not None:
                post_op = create_op
                post_target_path = match_trailing_slash(create_candidate, create_op.path)
        if post_op is None:
            put_op = self.openapi.match_path("PUT", collection_path)
            if put_op is not None:
                # Only treat PUT as a collection creator when its template does not end with a path parameter
                put_last = [s for s in put_op.path.strip("/").split("/") if s]
                if put_last and not (put_last[-1].startswith("{") and put_last[-1].endswith("}")):
                    post_op = put_op
                    post_target_path = match_trailing_slash(collection_path, put_op.path)
        item_base = post_op.path if post_op else collection_path
        if item_base.rstrip("/").endswith("/create"):
            item_base = item_base.rstrip("/")[: -len("/create")] or "/"
        item_op = find_item_operation(self.openapi, item_base)
        if post_op is None and item_op is not None and parent_path:
            nested = self._find_nested_create_path(collection_path, parent_path)
            if nested is not None:
                post_op, post_target_path = nested
        if post_op is None or item_op is None:
            return None
        if not self.client.budget.can_afford(2):
            return None

        seed = f"fx_{owner}_{self._seq + 1}"
        create_obs = self._send_create(
            owner=owner,
            collection_path=post_target_path,
            post_op=post_op,
            seed=seed,
            overrides=overrides,
            lookup_collection=collection_path,
        )
        if (
            create_obs is None
            or not create_obs.is_2xx
            or is_soft_error_obs(create_obs)
            or not isinstance(create_obs.body_json, dict)
        ):
            return None

        rid = extract_resource_id(create_obs.body_json)
        if not rid:
            return None

        item_col = collection_path.rstrip("/")
        if item_col.endswith("/create"):
            item_col = item_col[: -len("/create")] or "/"
        item_path = match_trailing_slash(f"{item_col.rstrip('/')}/{rid}", item_op.path)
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

    def probe_zero_param_post(
        self,
        *,
        actor: str,
        post_op: Operation,
        cleanup_actors: list[str] | None = None,
    ) -> Observation | None:
        """Send one FK-grounded 0-param POST probe for Role Lattice BFLA and immediately clean up any created item."""
        if not self.client.budget.can_afford(2):
            return None
        seed = f"fnpost_{actor}_{self._seq + 1}"
        obs = self._send_create(
            owner=actor,
            collection_path=post_op.path,
            post_op=post_op,
            seed=seed,
            overrides=None,
            tag="function_probe_post",
        )
        if obs is not None and obs.is_2xx and not is_soft_error_obs(obs) and isinstance(obs.body_json, dict):
            rid = extract_resource_id(obs.body_json)
            if rid:
                raw_del_path = f"{post_op.path.rstrip('/')}/{rid}"
                del_op = self.openapi.match_path("DELETE", raw_del_path)
                if del_op is not None:
                    del_path = match_trailing_slash(raw_del_path, del_op.path)
                    for cleaner in [actor, *(cleanup_actors or [])]:
                        if not self.client.budget.can_afford(1):
                            break
                        q = self.queries.queries_for(del_op.key, cleaner) if self.queries is not None else {}
                        try:
                            del_obs = self.client.send(
                                Probe(self._next_id("fn_cleanup"), cleaner, "DELETE", del_path, query=q, tag="cleanup")
                            )
                        except ProtectedOperationError:
                            break
                        if del_obs.is_2xx or del_obs.is_not_found:
                            break
        return obs

    def resolve_update_op(
        self,
        item_path: str,
        *,
        method: str | None = None,
    ) -> tuple[str, str, Operation] | None:
        """Resolve an item update operation: ``PATCH <item>``, ``PUT <item>``, or RPC ``POST <item>/update``."""
        candidates = (method.upper(),) if method else ("PATCH", "PUT", "POST")
        for m in candidates:
            if m in ("PATCH", "PUT"):
                op = self.openapi.match_path(m, item_path)
                if op is not None:
                    return m, match_trailing_slash(item_path, op.path), op
            elif m == "POST":
                upd_path = f"{item_path.rstrip('/')}/update"
                op = self.openapi.match_path("POST", upd_path)
                if op is not None:
                    return "POST", match_trailing_slash(upd_path, op.path), op
        return None

    def resolve_delete_op(self, item_path: str) -> tuple[str, Operation] | None:
        """Resolve an item delete operation: ``DELETE <item>`` or RPC ``DELETE <item>/delete``."""
        op = self.openapi.match_path("DELETE", item_path)
        if op is not None:
            return match_trailing_slash(item_path, op.path), op
        del_path = f"{item_path.rstrip('/')}/delete"
        op2 = self.openapi.match_path("DELETE", del_path)
        if op2 is not None:
            return match_trailing_slash(del_path, op2.path), op2
        return None

    def mutate_fixture(
        self,
        fixture: ProvisionedFixture,
        *,
        actor: str,
        changes: dict[str, Any],
        method: str | None = None,
        tag: str = "fixture_state",
    ) -> Observation | None:
        """Apply ``changes`` to ``fixture`` via PATCH, PUT, or RPC POST /update, with merged-body retry."""
        resolved = self.resolve_update_op(fixture.resource.item_path, method=method)
        if resolved is None:
            return None
        chosen_method, target_path, op = resolved
        query = self.queries.queries_for(op.key, actor) if self.queries is not None else {}

        raw_body = unwrap_object(fixture.resource.body) if isinstance(fixture.resource.body, dict) else None
        base_body = _clone_seed_body_for_create(fixture.resource.body) if isinstance(fixture.resource.body, dict) else {}
        body = {**base_body, **changes} if chosen_method in ("PUT", "POST") else dict(changes)
        # Preserve OpenAPI-declared required properties (including array/object fields) so strict PATCH/PUT handlers succeed.
        if isinstance(op.request_schema, dict):
            req_fields = op.request_schema.get("required")
            raw_props = op.request_schema.get("properties")
            req_props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
            if isinstance(req_fields, list):
                for rf in req_fields:
                    if not isinstance(rf, str) or rf in body:
                        continue
                    if raw_body is not None and raw_body.get(rf) is not None:
                        body[rf] = raw_body[rf]
                    elif isinstance(req_props.get(rf), dict):
                        body[rf] = generate_payload(req_props[rf], seed=f"req_{rf}")

        try:
            obs = self.client.send(
                Probe(
                    self._next_id("mutate"),
                    actor,
                    chosen_method,
                    target_path,
                    query=query,
                    body=body,
                    tag=tag,
                )
            )
            # If partial PATCH is rejected with 400/422 or a 2xx soft-error, retry once with the merged writable body.
            if (
                chosen_method == "PATCH"
                and (obs.status_code in (400, 422) or is_soft_error_obs(obs))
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
                            target_path,
                            query=query,
                            body=merged,
                            tag=tag,
                        )
                    )
            # If still 400/422 or soft-error, retry once with an observed valid scalar value for mutated field(s).
            if (
                (obs.status_code in (400, 422) or is_soft_error_obs(obs))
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
                    alt_body = {**base_body, **alt_changes} if (chosen_method in ("PUT", "POST") or base_body) else alt_changes
                    obs = self.client.send(
                        Probe(
                            self._next_id("mutate_obsval"),
                            actor,
                            chosen_method,
                            target_path,
                            query=query,
                            body=alt_body,
                            tag=tag,
                        )
                    )
            return obs
        except ProtectedOperationError:
            return None

    def has_delete_operation(self, item_path: str) -> bool:
        """Return True iff the OpenAPI spec declares a ``DELETE`` route matching ``item_path`` (or ``/delete``)."""
        return self.resolve_delete_op(item_path) is not None

    def cleanup(self, fixture: ProvisionedFixture, *, fallback_actors: tuple[str, ...] = ()) -> bool:
        """Delete a provisioned fixture as its owner (with optional fallback actors). Returns True if gone."""
        if fixture.cleaned_up:
            return True
        resolved_del = self.resolve_delete_op(fixture.resource.item_path)
        if resolved_del is None:
            return False
        del_path, del_op = resolved_del
        candidates: list[str] = [fixture.resource.owner]
        for fb in fallback_actors:
            if fb and fb not in candidates:
                candidates.append(fb)
        for cleaner in candidates:
            if not self.client.budget.can_afford(1):
                return False
            query = self.queries.queries_for(del_op.key, cleaner) if self.queries is not None else {}
            try:
                obs = self.client.send(
                    Probe(
                        self._next_id("cleanup"),
                        cleaner,
                        "DELETE",
                        del_path,
                        query=query,
                        tag="cleanup",
                    )
                )
            except ProtectedOperationError:
                continue
            if (obs.is_2xx and not is_soft_error_obs(obs)) or obs.is_not_found:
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
