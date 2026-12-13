"""Fixture record and create-payload construction and repair."""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any

from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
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


UNIQUE_LIKE_KEYS: frozenset[str] = frozenset(
    {"slug", "email", "username", "serial", "asset_tag", "tag", "code", "key"}
)


def is_fk_field(field_name: str, prop_schema: dict[str, Any] | None, known_stems: set[str]) -> bool:
    low = field_name.lower()
    if low in SKIP_FK_KEYS:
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


def clone_seed_body_for_create(
    seed_body: dict[str, Any],
    *,
    overrides: dict[str, Any] | None = None,
    seed: str = "",
) -> dict[str, Any]:
    """Build a sanitized payload from an observed valid resource body (strips read-only IDs)."""
    source = unwrap_object(seed_body) or {}
    cloned: dict[str, Any] = {}
    for k, v in source.items():
        if k.lower() in STRIP_CLONE_KEYS or v is None:
            continue
        if isinstance(v, (str, int, float, bool)):
            if seed and isinstance(v, str) and k.lower() in (UNIQUE_LIKE_KEYS | {"name", "title"}):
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
    repaired = dict(payload)
    changed = False
    props = (
        schema.get("properties", {})
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict)
        else {}
    )

    def _guess_value(fname: str, msg: str) -> Any:
        low_msg = msg.lower()
        choices = QUOTED_CHOICE_RE.findall(msg)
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
        for k, v in error_body.items():
            if k in ("detail", "message", "error", "statusCode", "code") or not isinstance(v, list) or not v:
                continue
            if isinstance(v[0], str):
                new_val = _guess_value(k, v[0])
                if repaired.get(k) != new_val:
                    repaired[k] = new_val
                    changed = True

    return repaired if changed else None
