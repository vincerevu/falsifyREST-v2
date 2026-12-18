"""Fresh fixture provisioning, state/membership mutations, and guaranteed cleanup."""
from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

from falsifyrest.engine.create_route import item_path_for, resolve_create_op, scalar_identifier
from falsifyrest.engine.fixture_deep import (
    DEEP_CREATE_STAGES,
    DeepPayloads,
)
from falsifyrest.engine.fixture_deep import STAGES_NEEDING_ERROR as _STAGES_NEEDING_ERROR
from falsifyrest.engine.fixture_deep import CreateContext as _CreateContext
from falsifyrest.engine.fixture_deep import canonical_body as _canonical
from falsifyrest.engine.fixture_deep import is_placeholder as _is_placeholder
from falsifyrest.engine.fixture_deep import rejected_body as _rejected_body
from falsifyrest.engine.fixture_payloads import (
    NON_FIELD_ERROR_KEYS,
    SKIP_FK_KEYS,
    UNIQUE_LIKE_KEYS,
    ProvisionedFixture,
    clone_nested_for_create,
    clone_seed_body_for_create,
    coerce_fk_value,
    deep_error_repair,
    hal_fill_missing,
    is_fk_field,
    rejected_fields,
    repair_payload_from_error,
    repair_rejected_body,
    sanitize_named_identifier,
    unique_violation_fields,
)
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.routes import extract_resource_id, find_item_operation, location_identifier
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


class FixtureManager(DeepPayloads):
    """Creates fresh server fixtures (JSON or multipart) for WRITE/DELETE/STATE/LIFECYCLE tests."""

    def __init__(
        self,
        *,
        client: HTTPClient,
        openapi: OpenAPISpec,
        seed_pool: SeedPool | None = None,
        queries: QueryCarrier | None = None,
        deep_payloads: bool = False,
        deep_action_bodies: bool = True,
    ) -> None:
        self.client = client
        self.openapi = openapi
        self.seed_pool = seed_pool
        self.queries = queries
        # Deep grounding: create and action bodies built from the owner's own records, typed foreign keys, and
        # repairs read from the server's error (see ``fixture_payloads``). Off for a hand-built ``GridConfig``.
        self.deep_payloads = deep_payloads
        # Of those, the sub-action bodies alone (``GridConfig.deep_action_bodies``): read by the sub-action
        # experiment, only when ``deep_payloads`` is on too. Create fixtures do not read it.
        self.deep_action_bodies = deep_action_bodies
        self._seq = 0
        self._seed_templates: dict[str, dict[str, Any]] = {}
        self._param_producers: dict[tuple[str, str], list[str]] = {}
        self._sample_payloads: dict[str, dict[str, Any]] = {}
        self._value_dictionary: dict[str, Any] = {}
        self._llm_repair_fn: Any = None
        self._create_winners: dict[str, str] = {}
        self._rejected_bodies: dict[tuple[str, str, str], Any] = {}
        # Fields the server reported as duplicate values; copied records get these suffixed on the next create.
        self._learned_unique: set[str] = set()
        # Write fields an owner's own update was refused for, by update operation: never picked again as a canary.
        self._rejected_write: dict[str, set[str]] = {}
        # Status of each remembered rejected body (deep payloads): a repair stage needs it when the body is not resent.
        self._rejected_status: dict[tuple[str, str, str], int | None] = {}

    def rejected_write_fields(self, op_key: str) -> frozenset[str]:
        """Fields the server named when it refused an update on ``op_key`` (learned from its own messages)."""
        return frozenset(self._rejected_write.get(op_key, ()))

    def _note_write_rejection(self, op_key: str, changes: dict[str, Any], obs: Observation) -> None:
        if not (obs.status_code in (400, 422) or is_soft_error_obs(obs)):
            return
        if unique_violation_fields(obs.body_json):
            return
        named = rejected_fields(changes, obs.body_json, obs.body_text)
        if named:
            self._rejected_write.setdefault(op_key, set()).update(named)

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
        seed: str = "",
    ) -> Any:
        """Populate foreign-key and untyped required fields in ``body`` with real observed values from ``seed_pool``."""
        if not isinstance(body, dict):
            return body
        if self.seed_pool is None:
            return dict(body)
        if self.deep_payloads:
            return self._fill_references_deep(
                op, owner, body, overrides=overrides, collection_path=collection_path or op.path, seed=seed,
                path_refs=self._path_references(op, collection_path),
            )
        return self._fill_foreign_keys_flat(op, owner, body, overrides, collection_path)

    def _fill_foreign_keys_flat(
        self,
        op: Operation,
        owner: str,
        body: dict[str, Any],
        overrides: dict[str, Any] | None,
        collection_path: str | None,
    ) -> Any:
        """The baseline filling: observed ids of any actor for foreign keys, dictionary/observed values for text."""
        assert self.seed_pool is not None
        filled = dict(body)
        override_keys = set(overrides.keys()) if overrides else set()
        props = (
            op.request_schema.get("properties", {})
            if isinstance(op.request_schema, dict) and isinstance(op.request_schema.get("properties"), dict)
            else {}
        )
        known_stems = set(self.seed_pool.stems().keys())
        required_keys = (
            {r for r in op.request_schema.get("required", []) if isinstance(r, str)}
            if isinstance(op.request_schema, dict) and isinstance(op.request_schema.get("required"), list)
            else set()
        )
        col_for_lookup = collection_path or op.path

        for key in list(filled.keys()):
            if key in override_keys or key.lower() in SKIP_FK_KEYS:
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
            elif is_fk_field(key, prop_schema, known_stems):
                ids = self.seed_pool.ids_for_stem(key, actor=owner) or self.seed_pool.ids_for_stem(key)
                if ids and str((prop_schema or {}).get("type", "")).lower() in ("integer", "number"):
                    ids = [i for i in ids if i.lstrip("-").isdigit()] or ids
                chosen_id = ids[0] if ids else self.seed_pool.nested_field_id(col_for_lookup, key)
                if chosen_id is None and key not in required_keys and _is_placeholder(filled[key]):
                    # No real record to point at: a made-up reference only gets the server to reject the body.
                    del filled[key]
                    continue
            if chosen_id is not None:
                filled[key] = coerce_fk_value(self.seed_pool.fk_value(chosen_id), prop_schema)
                continue
            if (
                explicit_paths
                and key not in required_keys
                and _is_placeholder(filled[key])
                and is_fk_field(key, prop_schema, known_stems)
            ):
                # A declared producer had no record to offer: the made-up reference only crashes the server.
                del filled[key]
                continue
            # For untyped required fields with synthetic placeholders, prefer DeepREST LLM value dictionary
            # or an observed real scalar value.
            if (
                key.lower() not in UNIQUE_LIKE_KEYS
                and key not in self._learned_unique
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
        """Send a create, then validation-aware fallbacks while the server rejects the body (400/422/soft error).

        Fallbacks: repair from the error, a clone of an observed seed, a stored sample, an LLM repair. The stage
        that last succeeded for this operation goes first, and after the first request no body the server already
        rejected for this owner is sent again."""
        query = self.queries.queries_for(post_op.key, owner) if self.queries is not None else {}
        if self.deep_payloads and not (
            "multipart/form-data" in post_op.request_media_type.lower() or _has_binary_field(post_op.request_schema)
        ):
            try:
                return self._send_create_deep(
                    owner=owner, collection_path=collection_path, post_op=post_op, seed=seed, overrides=overrides,
                    tag=tag, lookup=lookup_collection or collection_path, query=query,
                )
            except ProtectedOperationError:
                return None
        try:
            if "multipart/form-data" in post_op.request_media_type.lower() or _has_binary_field(post_op.request_schema):
                form_data, files = generate_multipart(post_op.request_schema, seed=seed)
                for k, v in (overrides or {}).items():
                    form_data[k] = str(v)
                filled_form = self._fill_foreign_keys(
                    post_op, owner, form_data, overrides=overrides, collection_path=lookup_collection or collection_path,
                    seed=seed,
                )
                form_data = {k: str(v) for k, v in filled_form.items()}
                return self.client.send(
                    Probe(self._next_id("create"), owner, post_op.method.upper(), collection_path, query=query,
                          body=form_data or None, files=files, tag=tag)
                )
            ctx = _CreateContext(owner, post_op, seed, overrides, lookup_collection or collection_path)
            obs: Observation | None = None
            last_error: Any = None
            sent: set[str] = set()
            for stage in self._create_stage_order(post_op.key):
                if obs is not None and (not _rejected_body(obs) or not self.client.budget.can_afford(1)):
                    break
                if stage in _STAGES_NEEDING_ERROR and last_error is None:
                    continue
                body = self._build_create_body(stage, ctx, last_error)
                if not body:
                    continue
                key = _canonical(body)
                memo_key = (post_op.key, owner, key)
                if key in sent or (sent and memo_key in self._rejected_bodies):
                    if memo_key in self._rejected_bodies and last_error is None:
                        last_error = self._rejected_bodies[memo_key]
                    continue
                sent.add(key)
                ctx.last_sent = body
                obs = self.client.send(
                    Probe(self._next_id(stage), owner, post_op.method.upper(), collection_path, query=query,
                          body=body, tag=tag)
                )
                ctx.last_status = obs.status_code
                if _rejected_body(obs):
                    self._rejected_bodies[memo_key] = obs.body_json
                    self._learned_unique |= unique_violation_fields(obs.body_json, obs.body_text)
                    last_error = obs.body_json if obs.body_json is not None else {"message": obs.body_text}
                elif obs.is_2xx:
                    self._create_winners[post_op.key] = stage
                    if stage == "create_llm_repair":
                        self._sample_payloads[post_op.key] = dict(body)
            return obs
        except ProtectedOperationError:
            return None

    def _create_stage_order(self, op_key: str) -> list[str]:
        order = list(DEEP_CREATE_STAGES if self.deep_payloads else _CREATE_STAGES)
        winner = self._create_winners.get(op_key)
        if winner and winner not in _STAGES_NEEDING_ERROR:
            order.remove(winner)
            order.insert(0, winner)
        return order

    def _build_create_body(self, stage: str, ctx: _CreateContext, last_error: Any) -> Any:
        """The body one create stage sends (FK-filled), or None when the stage has nothing to offer."""
        op, owner, overrides, seed = ctx.op, ctx.owner, ctx.overrides, ctx.seed
        if stage == "create":
            body = ctx.payload(self)
        elif stage == "create_refs":
            # The server crashed or refused without naming a field: it may need a parent the spec marks optional.
            if ctx.last_status is None or not (ctx.last_status >= 500 or ctx.last_status in (400, 422)):
                return None
            base = ctx.payload(self)
            if not isinstance(base, dict):
                return None
            refs = self._optional_references(op, owner, base, ctx.lookup)
            return {**base, **refs} if refs else None
        elif stage == "create_repair":
            basis = ctx.last_sent if isinstance(ctx.last_sent, dict) else ctx.payload(self)
            body = None
            if self.deep_payloads:
                body = deep_error_repair(
                    basis, last_error, json.dumps(last_error, default=str), status=ctx.last_status,
                    schema=op.request_schema, seed=seed, pick_reference=self._pick_reference(op, owner, ctx.lookup),
                )
            if body is None:
                body = repair_payload_from_error(basis, last_error, op.request_schema, self.seed_pool, owner, seed)
            if body is None and self.deep_payloads and isinstance(basis, dict):
                body = hal_fill_missing(basis, last_error, op.request_schema, seed)
            if body is not None and self.deep_payloads and isinstance(basis, dict):
                body = {k: v for k, v in body.items() if k in basis or k not in NON_FIELD_ERROR_KEYS}
            if body is None:
                body = sanitize_named_identifier(basis, json.dumps(last_error, default=str))
            if body is None:
                # A 5xx that names a field of the body ("undefined method 'avatar='") says that field is not accepted.
                body = repair_rejected_body(
                    basis, last_error, json.dumps(last_error, default=str), keep=frozenset(_required_names(op))
                )
        elif stage == "create_retry":
            template = self._seed_templates.get(ctx.lookup.rstrip("/"))
            if not template:
                return None
            base = ctx.base if isinstance(ctx.base, dict) else {}
            cloned = clone_seed_body_for_create(
                template, overrides=overrides, seed=seed, unique_keys=self._learned_unique
            )
            if self.deep_payloads:
                cloned = clone_nested_for_create(template, cloned)
            body = {**base, **_writable_only(cloned, op.request_schema)}
        elif stage == "create_full":
            # The minimal body crashed the server (5xx): servers that assume the usual optional fields are present
            # need them. Send every writable field, foreign keys resolved or dropped by the usual filling.
            if ctx.last_status is None or ctx.last_status < 500:
                return None
            body = generate_payload(
                op.request_schema, overrides=overrides, seed=seed, required_only=False, max_optional=24
            )
        elif stage == "create_sample":
            sample = self._sample_payloads.get(op.key)
            body = {**sample, **(overrides or {})} if sample else None
        else:
            if self._llm_repair_fn is None or not isinstance(ctx.payload(self), dict):
                return None
            body = self._llm_repair_fn(
                op_key=op.key, schema=op.request_schema, rejected_payload=ctx.payload(self), error_body=last_error
            )
            body = {**body, **(overrides or {})} if isinstance(body, dict) and body else None
        if not body:
            return None
        if stage == "create":
            return body
        return self._fill_foreign_keys(op, owner, body, overrides=overrides, collection_path=ctx.lookup, seed=seed)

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
        resolved = resolve_create_op(self.openapi, collection_path)
        post_op, post_target_path, item_base = resolved if resolved else (None, collection_path, collection_path)
        item_op = find_item_operation(self.openapi, item_base)
        if post_op is None and item_op is not None and parent_path:
            nested = self._find_nested_create_path(collection_path, parent_path)
            if nested is not None:
                post_op, post_target_path = nested
        if post_op is None or item_op is None:
            return None
        if not self.client.budget.can_afford(2):
            return None
        if self.deep_payloads:
            # The collection path may come from a seed without the create route's trailing slash (``/things``
            # for ``POST /things/``); frameworks that route only one form refuse or redirect the other.
            post_target_path = match_trailing_slash(post_target_path, post_op.path)

        seed = f"fx_{owner}_{self._seq + 1}"
        create_obs = self._send_create(
            owner=owner,
            collection_path=post_target_path,
            post_op=post_op,
            seed=seed,
            overrides=overrides,
            lookup_collection=collection_path,
        )
        if create_obs is None or not create_obs.is_2xx or is_soft_error_obs(create_obs):
            return None
        created_body = create_obs.body_json
        rid = extract_resource_id(created_body) if isinstance(created_body, dict) else scalar_identifier(created_body)
        if not rid:
            # A 201 with an empty body names the new record only in its Location header.
            rid = location_identifier(create_obs.headers, urlsplit(self.client.base_url).path)
            if rid and isinstance(created_body, dict):
                created_body = None
        if not rid:
            return None
        item_path = item_path_for(collection_path, item_op.path, rid)
        if not isinstance(created_body, dict):
            # The server answered with the new identifier alone ("my-item-2"): the item read-back must confirm it.
            created_body = self._read_back(owner, item_op, item_path)
            if created_body is None:
                return None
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
            body=created_body,
        )
        return ProvisionedFixture(resource=res)

    def _read_back(self, owner: str, item_op: Operation, item_path: str) -> dict[str, Any] | None:
        """``GET`` a just-created item as its owner; its object body, or None when it does not read back."""
        if not self.client.budget.can_afford(1):
            return None
        query = self.queries.queries_for(item_op.key, owner) if self.queries is not None else {}
        obs = self.client.send(
            Probe(self._next_id("create_readback"), owner, "GET", item_path, query=query, tag="fixture_create")
        )
        if not obs.is_2xx or is_soft_error_obs(obs) or not isinstance(obs.body_json, dict):
            return None
        return obs.body_json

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
        base_body = clone_seed_body_for_create(fixture.resource.body) if isinstance(fixture.resource.body, dict) else {}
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
            if actor == fixture.resource.owner:
                # Only the owner's own refusal says the field cannot be written; a tester's refusal is the very
                # authorization check later testers must still meet.
                self._note_write_rejection(op.key, changes, obs)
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


# ``create_repair`` runs again after each later stage on the body that stage sent (at most three repairs in all),
# so a server that reports its problems a few at a time is followed field by field; unchanged bodies are skipped.
_CREATE_STAGES = (
    "create", "create_repair", "create_retry", "create_full", "create_repair", "create_sample", "create_repair",
    "create_llm_repair",
)



def _has_binary_field(schema: Any) -> bool:
    """A body schema with a file field: servers take it as a multipart upload even when the spec says JSON."""
    props = schema.get("properties") if isinstance(schema, dict) else None
    return isinstance(props, dict) and any(
        isinstance(p, dict) and str(p.get("format", "")).lower() == "binary" and not p.get("readOnly")
        for p in props.values()
    )


def _required_names(op: Operation) -> list[str]:
    req = op.request_schema.get("required") if isinstance(op.request_schema, dict) else None
    return [r for r in req if isinstance(r, str)] if isinstance(req, list) else []


def _writable_only(body: dict[str, Any], schema: Any) -> dict[str, Any]:
    """Keep the fields of a cloned record the request schema accepts: declared, not read-only.

    A record read back from the server carries response-only fields (``avatar``, ``_type``, counters) that a create
    handler may crash on. A schema that declares no properties leaves the body as it is."""
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or not props:
        return body
    return {k: v for k, v in body.items() if k in props and not (isinstance(props[k], dict) and props[k].get("readOnly"))}
