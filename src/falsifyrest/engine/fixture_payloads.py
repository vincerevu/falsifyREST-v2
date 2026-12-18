"""Fixture record and create-payload construction and repair."""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any

from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.vocabulary import UNIQUE_COLUMN_RES, UNIQUE_LIKE_KEYS, UNIQUE_VIOLATION_RE
from falsifyrest.substrate.models import (
    Resource,
    unwrap_object,
)
from falsifyrest.substrate.openapi import (
    generate_payload,
)

STRIP_CLONE_KEYS = frozenset(
    {"id", "uuid", "_id", "createdat", "created_at", "updatedat", "updated_at", "creatorid", "ownerid"}
)


SKIP_FK_KEYS = frozenset(
    {"id", "uuid", "_id", "creatorid", "creator_id", "ownerid", "owner_id", "userid", "user_id", "authorid", "author_id"}
)


def coerce_fk_value(raw_id: str, prop_schema: dict[str, Any] | None) -> Any:
    schema_type = str((prop_schema or {}).get("type", "")).lower()
    if schema_type == "string":
        return str(raw_id)
    if schema_type in ("integer", "number") or (not schema_type and raw_id.isdigit()):
        try:
            return int(raw_id)
        except ValueError:
            return raw_id
    return str(raw_id)


def hal_errors(error_body: Any) -> list[tuple[str, str, str]]:
    """``(attribute, errorIdentifier, message)`` from HAL/JSON-API style bodies that nest per-field errors under
    ``_embedded`` (a single error carries ``details.attribute``; several sit in ``_embedded.errors``)."""
    out: list[tuple[str, str, str]] = []
    if not isinstance(error_body, dict):
        return out

    def _one(err: Any) -> None:
        if not isinstance(err, dict):
            return
        emb = err.get("_embedded")
        details = emb.get("details") if isinstance(emb, dict) else None
        attr = details.get("attribute") if isinstance(details, dict) else None
        if isinstance(attr, str) and attr:
            out.append((attr, str(err.get("errorIdentifier", "")), str(err.get("message", ""))))

    _one(error_body)
    emb = error_body.get("_embedded")
    errs = emb.get("errors") if isinstance(emb, dict) else None
    if isinstance(errs, list):
        for err in errs:
            _one(err)
    return out


_MISSING_REF_RE = re.compile(r"(?i)invalid pk|invalid (?:hyperlink|link)|object does not exist|does not exist")
_READONLY_RE = re.compile(r"(?i)read.?only|not writable")
_MISSING_LINK_RE = re.compile(r"(?i)can'?t be blank|must exist|is required|must be present|is invalid|does not exist")


def repair_hal_payload(
    payload: Any, error_body: Any, seed_pool: SeedPool | None, owner: str, seed: str
) -> dict[str, Any] | None:
    """Repair a body from per-attribute HAL errors: drop attributes the server says are read-only, link missing
    references (``_links.<attr>.href``) to real records of that type, and make a duplicate identifier unique."""
    errors = hal_errors(error_body)
    if not isinstance(payload, dict) or not errors:
        return None
    repaired = {k: (dict(v) if isinstance(v, dict) else v) for k, v in payload.items()}
    links = repaired.get("_links") if isinstance(repaired.get("_links"), dict) else None
    changed = False
    for attr, ident, msg in errors:
        name = attr.split(".")[0]
        if _READONLY_RE.search(ident) or _READONLY_RE.search(msg):
            if name in repaired and name != "_links":
                repaired.pop(name)
                changed = True
            if links is not None and name in links:
                links.pop(name)
                changed = True
        elif UNIQUE_VIOLATION_RE.search(msg):
            cur = repaired.get(name)
            if isinstance(cur, str) and cur:
                stem = re.sub(r"[^a-z0-9]+", "-", cur.lower()).strip("-")[:24] or name
                repaired[name] = f"{stem}-{re.sub(r'[^a-z0-9]+', '-', seed.lower()).strip('-')}"
                changed = True
        elif _MISSING_LINK_RE.search(msg) and seed_pool is not None and "." not in attr:
            if links is not None and name in links and isinstance(links[name], dict) and links[name].get("href"):
                continue
            refs = seed_pool.refs_for_stem(name, actor=owner)
            if refs:
                if links is None:
                    links = {}
                    repaired["_links"] = links
                col, rid = refs[0]
                links[name] = {"href": f"{col.rstrip('/')}/{rid}"}
                changed = True
    if links is not None:
        repaired["_links"] = links
    return repaired if changed else None


_ENVELOPE_KEYS = frozenset({"detail", "message", "error", "statusCode", "code"})


def _field_messages(error_body: Any) -> list[tuple[str, str]]:
    """(field, message) pairs from FastAPI, NestJS, DRF, Laravel and Symfony-form style error bodies."""
    pairs: list[tuple[str, str]] = []
    if not isinstance(error_body, dict):
        return pairs
    pairs.extend((attr, msg) for attr, _ident, msg in hal_errors(error_body))
    detail = error_body.get("detail")
    if isinstance(detail, list):
        for err in detail:
            if isinstance(err, dict) and isinstance(err.get("loc"), list) and err["loc"]:
                pairs.append((str(err["loc"][-1]), str(err.get("msg", ""))))
    messages = error_body.get("message")
    raw_messages = messages if isinstance(messages, list) else [messages] if isinstance(messages, str) else []
    for raw in raw_messages:
        m = NESTJS_FIELD_RE.match(raw.strip()) if isinstance(raw, str) else None
        if m:
            pairs.append((m.group(1), m.group(3)))

    def _walk(fmap: dict[str, Any], depth: int) -> None:
        for k, v in fmap.items():
            if k in _ENVELOPE_KEYS:
                continue
            if isinstance(v, list) and v and isinstance(v[0], str):
                pairs.append((str(k), v[0]))
            elif isinstance(v, dict) and depth < 4:
                errs = v.get("errors")
                if isinstance(errs, list) and errs and isinstance(errs[0], str):
                    pairs.append((str(k), errs[0]))
                _walk(v, depth + 1)

    _walk(error_body, 0)
    return pairs


def rejected_fields(body: dict[str, Any], error_body: Any, error_text: str) -> set[str]:
    """Keys of ``body`` the server's rejection names, or whose sent text value it echoes back."""
    named = {f for f, _msg in _field_messages(error_body)}
    out = {k for k in body if k in named}
    text = error_text or ""
    for k, v in body.items():
        if k in out:
            continue
        if named:
            continue  # the server named the fields it rejects; an echoed value elsewhere does not add more
        echoed = isinstance(v, str) and len(v) >= 6 and v in text
        if echoed or re.search(rf"(?<![A-Za-z0-9_]){re.escape(k)}(?![A-Za-z0-9_])", text):
            out.add(k)
    return out


def repair_rejected_body(
    body: dict[str, Any] | None, error_body: Any, error_text: str, *, keep: frozenset[str] = frozenset()
) -> dict[str, Any] | None:
    """Drop the fields a rejection names (never those in ``keep``); None when nothing can be repaired."""
    if not isinstance(body, dict) or not body:
        return None
    if unique_violation_fields(error_body):
        return None
    drop = rejected_fields(body, error_body, error_text) - keep
    if not drop:
        return None
    return {k: v for k, v in body.items() if k not in drop}


def unique_violation_fields(error_body: Any, error_text: str = "") -> set[str]:
    """Fields a rejected body names as duplicate values (from the server's validation message or the database
    integrity error it passes through)."""
    fields = {f for f, msg in _field_messages(error_body) if UNIQUE_VIOLATION_RE.search(msg)}
    for rx in UNIQUE_COLUMN_RES:
        for m in rx.finditer(error_text or ""):
            for col in m.group(1).split(","):
                name = col.strip().split(".")[-1]
                if name:
                    fields.add(name)
    return fields


_CHARSET_MSG_RE = re.compile(r"(?i)\b(?:alphanumeric|only (?:letters|characters)|allowed characters|invalid characters?)\b")


def sanitize_named_identifier(payload: Any, error_text: str) -> dict[str, Any] | None:
    """A rejection that restricts a named field to identifier characters: rewrite that field's text value."""
    if not isinstance(payload, dict) or not _CHARSET_MSG_RE.search(error_text or ""):
        return None
    out = dict(payload)
    changed = False
    for k, v in payload.items():
        if isinstance(v, str) and re.search(rf"(?<![A-Za-z0-9_]){re.escape(k)}(?![A-Za-z0-9_])", error_text):
            clean = re.sub(r"[^A-Za-z0-9_]", "_", v)
            if clean != v:
                out[k] = clean
                changed = True
    return out if changed else None


def is_fk_field(field_name: str, prop_schema: dict[str, Any] | None, known_stems: set[str]) -> bool:
    low = field_name.lower()
    if low in SKIP_FK_KEYS:
        return False
    if low.endswith(("_id", "_uuid")) or (len(field_name) > 2 and field_name.endswith(("Id", "Uuid"))):
        return True
    schema_type = str((prop_schema or {}).get("type", "")).lower()
    if schema_type not in ("integer", "number"):
        return False
    stem = normalize_stem(field_name)
    if stem in known_stems:
        return True
    # A bare field (``plan``, ``category``) names the record type a longer collection stem ends with
    # (``nutritionplan``, ``measurementcategory``).
    return len(stem) >= 4 and any(c.endswith(stem) for c in known_stems)


@dataclass
class ProvisionedFixture:
    """A newly created disposable object that must be cleaned up after testing."""

    resource: Resource
    cleaned_up: bool = False


def clone_seed_body_for_create(
    seed_body: dict[str, Any],
    *,
    overrides: dict[str, Any] | None = None,
    seed: str = "",
    unique_keys: frozenset[str] | set[str] = frozenset(),
) -> dict[str, Any]:
    """Build a sanitized payload from an observed valid resource body (strips read-only IDs)."""
    source = unwrap_object(seed_body) or {}
    cloned: dict[str, Any] = {}
    for k, v in source.items():
        if k.lower() in STRIP_CLONE_KEYS or v is None:
            continue
        if isinstance(v, (str, int, float, bool)):
            if seed and isinstance(v, str) and k.lower() in (UNIQUE_LIKE_KEYS | {"name", "title"} | {u.lower() for u in unique_keys}):
                cloned[k] = f"{v[:32]}-{seed}" if k.lower() != "email" else f"{seed}@example.test"
            else:
                cloned[k] = v
        elif isinstance(v, list) and v and all(isinstance(x, (str, int, float, bool)) for x in v):
            cloned[k] = list(v[:3])
    if overrides:
        cloned.update(overrides)
    return cloned


QUOTED_CHOICE_RE = re.compile(r"'([^']{1,40})'")


NESTJS_FIELD_RE = re.compile(r"^(?:property\s+)?([A-Za-z0-9_.\-]+)\s+(must|should)\s+(.+)$", re.I)


def repair_payload_from_error(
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
    hal_fixed = repair_hal_payload(payload, error_body, seed_pool, owner, seed)
    if hal_fixed is not None:
        return hal_fixed
    repaired = dict(payload)
    changed = False
    props = (
        schema.get("properties", {})
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict)
        else {}
    )

    def _guess_value(fname: str, msg: str) -> Any:
        low_msg = msg.lower()
        if UNIQUE_VIOLATION_RE.search(msg):
            return f"{str(repaired.get(fname) or fname)[:32]}-{seed}"
        if _MISSING_REF_RE.search(msg) and seed_pool is not None:
            # "Invalid pk \"1\" - object does not exist": the value must be a real id of that record type.
            ids = seed_pool.ids_for_stem(fname, actor=owner) or seed_pool.ids_for_stem(fname)
            if ids:
                return coerce_fk_value(
                    seed_pool.fk_value(ids[0]), props.get(fname) if isinstance(props.get(fname), dict) else None
                )
        choices = QUOTED_CHOICE_RE.findall(msg)
        if choices and ("should be" in low_msg or "one of" in low_msg or "enum" in low_msg or "valid" in low_msg):
            return choices[0]
        if "uuid" in low_msg:
            if seed_pool is not None:
                ids = seed_pool.ids_for_stem(fname, actor=owner) or seed_pool.ids_for_stem(fname)
                if ids:
                    return seed_pool.fk_value(ids[0])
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
            m = NESTJS_FIELD_RE.match(raw_m.strip())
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
        maps = [error_body, *(v for v in error_body.values() if isinstance(v, dict))]
        for fmap in maps:
            for k, v in fmap.items():
                if k in _ENVELOPE_KEYS or not isinstance(v, list) or not v:
                    continue
                if isinstance(v[0], str):
                    new_val = _guess_value(k, v[0])
                    if repaired.get(k) != new_val:
                        repaired[k] = new_val
                        changed = True

    return repaired if changed else None
