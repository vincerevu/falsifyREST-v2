"""Deep create payloads (``FixtureManager.deep_payloads``, on with deep grounding).

A create body references the parent its path names, else the owner's own records (never another actor's, never a
slug in an id field), typed for each field; nested objects are filled the same way. Rejected bodies are repaired from
the server's error (duplicates varied, bounds met, missing fields and references filled), a 415 is resent as
multipart, optional references are added when the bare body crashes the server, and no body the server already
refused for an owner is sent again."""
from __future__ import annotations

import json
import re
from typing import Any

from falsifyrest.engine.fixture_payloads import (
    NON_FIELD_ERROR_KEYS,
    SKIP_FK_KEYS,
    UNIQUE_LIKE_KEYS,
    echoed_unique_fields,
    id_shaped,
    is_fk_field,
    is_secret_field,
    strong_secret,
    typed_reference,
    unique_set_fields,
    unique_violation_fields,
    vary_value,
)
from falsifyrest.grounding.seed_pool import normalize_stem
from falsifyrest.substrate.models import Observation, Operation, Probe, Resource, is_soft_error_obs
from falsifyrest.substrate.openapi import generate_multipart, generate_payload

STAGES_NEEDING_ERROR = frozenset({"create_repair", "create_llm_repair"})
# Deep payloads add the optional-reference stage right after the first body.
DEEP_CREATE_STAGES = (
    "create", "create_refs", "create_repair", "create_retry", "create_full", "create_repair", "create_sample",
    "create_repair", "create_llm_repair",
)


class DeepPayloads:
    """Mixin of ``FixtureManager``: the deep-payload create path (state lives on the manager)."""

    seed_pool: Any
    client: Any
    openapi: Any
    deep_payloads: bool
    _param_producers: dict[tuple[str, str], list[str]]
    _value_dictionary: dict[str, Any]
    _learned_unique: set[str]
    _rejected_bodies: dict[tuple[str, str, str], Any]
    _rejected_status: dict[tuple[str, str, str], int | None]
    _create_winners: dict[str, str]
    _sample_payloads: dict[str, dict[str, Any]]

    def reference_creates(self, resource: Resource) -> list[tuple[Operation, str, Any]]:
        """Creates without path parameters whose body has a reference field to ``resource``'s collection (a producer
        edge, or a reference-named field of that collection's stem), each with the field and ``resource``'s id typed
        for it (an id, never a slug). One field per create."""
        if self.seed_pool is None or not resource.collection_path:
            return []
        pool = self.seed_pool
        col = resource.collection_path.rstrip("/") or "/"
        stems = pool.stems()
        known = set(stems)
        ref = pool.reference_id(resource.resource_id)
        out: list[tuple[Operation, str, Any]] = []
        for op in self.openapi.operations_by_method("POST"):
            schema = op.request_schema
            props = schema.get("properties") if isinstance(schema, dict) else None
            if op.path_params or not isinstance(props, dict):
                continue
            for name, prop in props.items():
                if not isinstance(prop, dict) or prop.get("readOnly"):
                    continue
                producers = {pp.rstrip("/") or "/" for pp in self._param_producers.get((op.key, name), ())}
                stem_cols = {pp.rstrip("/") or "/" for pp in stems.get(normalize_stem(name), ())}
                linked = col in producers or (
                    not producers and col in stem_cols and self._is_reference(op, name, prop, None, known)
                )
                if linked and id_shaped(ref, prop):
                    out.append((op, name, typed_reference(ref, prop)))
                    break
        return out

    def _path_references(self, op: Operation, concrete: str | None) -> dict[str, str]:
        """``{stem: id}`` of the parents the concrete request path names (``/projects/7/hooks`` -> ``{"project": "7"}``):
        a body field referencing that type must reference the same parent."""
        if not concrete or "{" not in op.path or self.seed_pool is None:
            return {}
        tpl = [s for s in op.path.strip("/").split("/") if s]
        got = [s for s in concrete.split("?", 1)[0].strip("/").split("/") if s]
        if len(got) < len(tpl):
            return {}
        out: dict[str, str] = {}
        for i, seg in enumerate(tpl):
            if seg.startswith("{") and i > 0 and not tpl[i - 1].startswith("{") and i < len(got):
                stem = normalize_stem(tpl[i - 1])
                if stem:
                    out[stem] = self.seed_pool.reference_id(got[i])
        return out

    def own_reference(
        self,
        op: Operation,
        key: str,
        prop_schema: dict[str, Any] | None,
        owner: str,
        *,
        exclude: tuple[Any, ...] = (),
        loose: bool = False,
    ) -> Any | None:
        """A real id of one of ``owner``'s own records for reference field ``key``, in the field's shape (never a slug,
        never another actor's record); None when the owner has none that fits."""
        excluded: set[str] = set()
        for x in exclude:
            excluded |= {str(v) for v in (x if isinstance(x, list) else [x]) if v is not None}
        for ref in self._own_reference_ids(op, key, prop_schema, owner, loose=loose):
            if ref not in excluded:
                return typed_reference(ref, prop_schema)
        return None

    def _own_reference_ids(
        self, op: Operation, key: str, prop_schema: dict[str, Any] | None, owner: str, *, loose: bool = False
    ) -> list[str]:
        """The ids (slugs mapped to ids, id-shaped for the field) of ``owner``'s own records ``key`` can reference."""
        if self.seed_pool is None:
            return []
        pool = self.seed_pool
        raw: list[str] = []
        for ppath in self._param_producers.get((op.key, key), []):
            raw += [i for i in pool.ids_for_path(ppath, actor=owner) if i not in raw]
        if not raw:
            raw = pool.own_ids_for_stem(key, owner, loose=loose)
        out: list[str] = []
        for rid in raw:
            ref = pool.reference_id(rid)
            if id_shaped(ref, prop_schema) and ref not in out:
                out.append(ref)
        return out

    def _is_reference(self, op: Operation, key: str, prop: dict[str, Any] | None, value: Any, known: set[str]) -> bool:
        if self._param_producers.get((op.key, key)):
            return True
        if is_fk_field(key, prop, known):
            return True
        low = key.lower()
        listy = isinstance(value, list) or str((prop or {}).get("type", "")).lower() == "array"
        return listy and (low.endswith("_ids") or (len(key) > 3 and key.endswith(("Ids", "IDs"))))

    def _fill_references_deep(
        self,
        op: Operation,
        owner: str,
        body: dict[str, Any],
        *,
        overrides: dict[str, Any] | None,
        collection_path: str,
        seed: str,
        path_refs: dict[str, str],
        schema: dict[str, Any] | None = None,
        depth: int = 0,
    ) -> dict[str, Any]:
        """Deep-payload reference filling: the parent the path names, else the owner's own records, typed for the
        field (a list for an array field, digits for an integer, never a slug); nested objects and lists of objects
        are filled the same way and an empty nested object gets its schema's fields. A made-up optional reference
        is dropped; a real value already there (a template, a sample) is kept unless it is not id-shaped."""
        assert self.seed_pool is not None
        pool = self.seed_pool
        schema = op.request_schema if schema is None else schema
        props = schema.get("properties") if isinstance(schema, dict) and isinstance(schema.get("properties"), dict) else {}
        required = (
            {r for r in schema.get("required", []) if isinstance(r, str)}
            if isinstance(schema, dict) and isinstance(schema.get("required"), list) else set()
        )
        known = set(pool.stems().keys())
        override_keys = set(overrides or {}) if depth == 0 else set()
        filled = dict(body)
        for key in list(filled):
            if key in override_keys:
                continue
            prop = props.get(key) if isinstance(props.get(key), dict) else None
            val = filled[key]
            if depth < 3 and (isinstance(val, dict) or (
                isinstance(val, list) and val and all(isinstance(x, dict) for x in val)
            )):
                filled[key] = self._fill_nested(op, owner, val, prop, collection_path, f"{seed}_{key}", path_refs, depth)
                continue
            placeholder = is_placeholder(val) or (
                isinstance(val, list) and bool(val) and all(is_placeholder(x) for x in val)
            )
            if depth == 0 and key.lower() in SKIP_FK_KEYS:
                continue
            if not self._is_reference(op, key, prop, val, known):
                if isinstance(val, str) and val.endswith("-val"):
                    filled[key] = self._plain_placeholder(key, val, seed, collection_path)
                continue
            stem = normalize_stem(key)
            parent_ref = path_refs.get(stem)
            if parent_ref is not None and id_shaped(parent_ref, prop):
                filled[key] = typed_reference(parent_ref, prop)
                continue
            own_ids = self._own_reference_ids(op, key, prop, owner, loose=placeholder)
            if not placeholder:
                # A real value (a template, a sample): kept when it is an id of the field's shape (a slug is mapped
                # to its record's id) and, when the owner has records of that type, one of the owner's own.
                first = first_value(val)
                ref = pool.reference_id(str(first)) if first is not None and not isinstance(first, bool) else None
                if ref is not None and id_shaped(ref, prop) and (not own_ids or ref in own_ids):
                    if ref != str(first):
                        filled[key] = typed_reference(ref, prop)
                    continue
            if own_ids:
                filled[key] = typed_reference(own_ids[0], prop)
                continue
            if key not in required:
                del filled[key]  # no real record to point at: a made-up optional reference only gets a rejection
                continue
            # A required reference the owner has no record for: any real, id-shaped record (shared ones first).
            shared = pool.shared_ids()
            cands = pool.ids_for_stem(key)
            cands.sort(key=lambda i: i not in shared)
            for rid in cands:
                ref = pool.reference_id(rid)
                if id_shaped(ref, prop):
                    filled[key] = typed_reference(ref, prop)
                    break
        return filled

    def _fill_nested(
        self, op: Operation, owner: str, val: Any, prop: dict[str, Any] | None, collection_path: str, seed: str,
        path_refs: dict[str, str], depth: int,
    ) -> Any:
        """A nested object (an empty one gets its schema's fields) or a list of objects, references filled."""
        if isinstance(val, dict):
            nested = prop if prop is not None and isinstance(prop.get("properties"), dict) else {}
            if not val and nested:
                val = generate_payload(nested, seed=seed, required_only=False, max_optional=6)
            if not isinstance(val, dict):
                return val
            return self._fill_references_deep(
                op, owner, val, overrides=None, collection_path=collection_path, seed=seed, path_refs=path_refs,
                schema=nested, depth=depth + 1,
            )
        items = prop.get("items") if prop is not None and isinstance(prop.get("items"), dict) else {}
        return [
            self._fill_references_deep(
                op, owner, x, overrides=None, collection_path=collection_path, seed=seed, path_refs=path_refs,
                schema=items, depth=depth + 1,
            )
            for x in val
        ]

    def _plain_placeholder(self, key: str, val: str, seed: str, collection_path: str) -> Any:
        """A made-up text value: a strong secret, an address, a dictionary or observed value, else unchanged."""
        if is_secret_field(key):
            return strong_secret(seed)
        if "email" in key.lower():
            return f"{re.sub(r'[^a-z0-9]+', '.', seed.lower()).strip('.') or 'fx'}@example.test"
        if key.lower() in UNIQUE_LIKE_KEYS or key in self._learned_unique:
            return val
        if key in self._value_dictionary or key.lower() in self._value_dictionary:
            return self._value_dictionary.get(key, self._value_dictionary.get(key.lower()))
        obs_vals = self.seed_pool.observed_field_values(collection_path, key) if self.seed_pool is not None else []
        return obs_vals[0] if obs_vals else val

    def _optional_references(self, op: Operation, owner: str, body: dict[str, Any], lookup: str) -> dict[str, Any]:
        """Optional reference fields the body leaves out, each set to one of the owner's own records (a server that
        needs a parent the spec marks optional answers the bare body with a 500)."""
        props = (
            op.request_schema.get("properties")
            if isinstance(op.request_schema, dict) and isinstance(op.request_schema.get("properties"), dict) else {}
        )
        if self.seed_pool is None or not props:
            return {}
        known = set(self.seed_pool.stems().keys())
        path_refs = self._path_references(op, lookup)
        out: dict[str, Any] = {}
        for key, prop in props.items():
            if key in body or not isinstance(prop, dict) or prop.get("readOnly") or key.lower() in SKIP_FK_KEYS:
                continue
            if not self._is_reference(op, key, prop, None, known):
                continue
            parent_ref = path_refs.get(normalize_stem(key))
            if parent_ref is not None and id_shaped(parent_ref, prop):
                out[key] = typed_reference(parent_ref, prop)
                continue
            own = self.own_reference(op, key, prop, owner)
            if own is not None:
                out[key] = own
        return out

    def _apply_learned_unique(self, body: Any, seed: str) -> Any:
        """Vary every field the server has reported as duplicate (deep payloads): a fixed name or a copied record
        otherwise collides on every create."""
        if not isinstance(body, dict) or not self._learned_unique:
            return body
        out = dict(body)
        for k in self._learned_unique & set(out):
            if isinstance(out[k], str):
                out[k] = vary_value(out[k], seed)
        return out

    def _learn_unique(self, body: Any, obs: Observation) -> None:
        text = obs.body_text or ""
        fields = unique_violation_fields(obs.body_json, text) | unique_set_fields(obs.body_json, text)
        if isinstance(body, dict):
            fields |= echoed_unique_fields(body, obs.status_code, text)
            fields &= set(body)
        self._learned_unique |= {f for f in fields if f not in NON_FIELD_ERROR_KEYS}

    def _multipart_retry(
        self, owner: str, post_op: Operation, path: str, query: dict[str, Any], body: Any, seed: str, tag: str,
        obs: Observation,
    ) -> Observation | None:
        """A 415 for a JSON body where the spec or the server names multipart/form-data: the same fields as a form,
        nested values as JSON text, with a file part."""
        declared = isinstance(post_op.raw, dict) and "multipart/form-data" in json.dumps(
            (post_op.raw.get("requestBody") or {}), default=str
        )
        if not (declared or "multipart/form-data" in (obs.body_text or "").lower()):
            return None
        if not self.client.budget.can_afford(1):
            return None
        _form, files = generate_multipart(post_op.request_schema, seed=seed)
        form = {
            k: (json.dumps(v) if isinstance(v, (dict, list)) else str(v))
            for k, v in (body if isinstance(body, dict) else {}).items()
            if k not in files and v is not None
        }
        return self.client.send(
            Probe(self._next_id("create_multipart"), owner, post_op.method.upper(), path, query=query,
                  body=form or None, files=files, tag=tag)
        )

    def _pick_reference(self, op: Operation, owner: str, lookup: str) -> Any:
        props = (
            op.request_schema.get("properties")
            if isinstance(op.request_schema, dict) and isinstance(op.request_schema.get("properties"), dict) else {}
        )

        def pick(name: str, exclude: tuple[Any, ...]) -> Any | None:
            prop = props.get(name) if isinstance(props.get(name), dict) else None
            parent_ref = self._path_references(op, lookup).get(normalize_stem(name))
            if parent_ref is not None and parent_ref not in {str(x) for x in exclude} and id_shaped(parent_ref, prop):
                return typed_reference(parent_ref, prop)
            return self.own_reference(op, name, prop, owner, exclude=exclude, loose=True)

        return pick

    def _send_create_deep(
        self,
        *,
        owner: str,
        collection_path: str,
        post_op: Operation,
        seed: str,
        overrides: dict[str, Any] | None,
        tag: str,
        lookup: str,
        query: dict[str, Any],
    ) -> Observation | None:
        """``_send_create`` with deep payloads: the owner's own references, a stage adding the optional references
        the spec leaves out, repairs read from the error, varied duplicate values, a multipart resend on a 415, and no
        body this owner already had rejected is sent again (its remembered error feeds the repair stages)."""
        ctx = CreateContext(owner, post_op, seed, overrides, lookup)
        obs: Observation | None = None
        last_error: Any = None
        sent: set[str] = set()
        multipart_tried = False
        for stage in self._create_stage_order(post_op.key):
            if obs is not None and (not rejected_body(obs) or not self.client.budget.can_afford(1)):
                break
            if stage in STAGES_NEEDING_ERROR and last_error is None:
                continue
            body = self._apply_learned_unique(self._build_create_body(stage, ctx, last_error), seed)
            if not body:
                continue
            key = canonical_body(body)
            memo_key = (post_op.key, owner, key)
            if key in sent or memo_key in self._rejected_bodies:
                if memo_key in self._rejected_bodies and key not in sent:
                    sent.add(key)
                    last_error = self._rejected_bodies[memo_key]
                    ctx.last_sent = body
                    ctx.last_status = self._rejected_status.get(memo_key)
                continue
            sent.add(key)
            ctx.last_sent = body
            obs = self.client.send(
                Probe(self._next_id(stage), owner, post_op.method.upper(), collection_path, query=query,
                      body=body, tag=tag)
            )
            if obs.status_code == 415 and not multipart_tried:
                multipart_tried = True
                retried = self._multipart_retry(owner, post_op, collection_path, query, body, seed, tag, obs)
                if retried is not None:
                    obs = retried
            ctx.last_status = obs.status_code
            if rejected_body(obs):
                err = obs.body_json if obs.body_json is not None else {"message": obs.body_text}
                self._rejected_bodies[memo_key] = err
                self._rejected_status[memo_key] = obs.status_code
                self._learn_unique(body, obs)
                last_error = err
            elif obs.is_2xx:
                self._create_winners[post_op.key] = stage
                if stage == "create_llm_repair":
                    self._sample_payloads[post_op.key] = dict(body)
        return obs


def rejected_body(obs: Observation) -> bool:
    """The server refused the body itself (validation, or an internal error such as a uniqueness clash surfacing
    as a 500), so another body may succeed. Gateway errors (502-504) are transient and say nothing about the body."""
    return obs.status_code in (400, 409, 422, 500) or is_soft_error_obs(obs)


def is_placeholder(value: Any) -> bool:
    """A value the payload generator made up (``<field>-val`` text, or the bare default integer)."""
    return value == 1 or (isinstance(value, str) and value.endswith("-val"))


def first_value(value: Any) -> Any:
    return value[0] if isinstance(value, list) and value else value


def canonical_body(body: Any) -> str:
    return json.dumps(body, sort_keys=True, default=str)


class CreateContext:
    """One create call's inputs; the generated payload is built once, on first use."""

    def __init__(self, owner: str, op: Operation, seed: str, overrides: dict[str, Any] | None, lookup: str) -> None:
        self.owner, self.op, self.seed, self.overrides, self.lookup = owner, op, seed, overrides, lookup
        self.base: Any = generate_payload(op.request_schema, overrides=overrides, seed=seed, required_only=True)
        self._payload: Any = None
        self.last_sent: Any = None
        self.last_status: int | None = None

    def payload(self, manager: Any) -> Any:
        if self._payload is None:
            self._payload = manager._fill_foreign_keys(
                self.op, self.owner, self.base, overrides=self.overrides, collection_path=self.lookup, seed=self.seed
            )
        return self._payload
