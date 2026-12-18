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


# --- Deep payloads (``FixtureManager.deep_payloads``): typed references and repairs read from the server's error ---

# Keys of an error envelope; never body fields (``non_field_errors`` names a rule over several fields).
NON_FIELD_ERROR_KEYS = frozenset(
    {"non_field_errors", "__all__", "detail", "message", "error", "errors", "code", "statusCode", "status", "title"}
)
_UNIQUE_SET_RE = re.compile(r"(?i)\bfields?\s+([\w ,]+?)\s+must make a unique set")
_MIN_RE = re.compile(
    r"(?i)(?:greater than or equal to|at least|no less than|minimum(?: value)?(?: is| of)?|>=)\s*(-?\d+(?:\.\d+)?)"
)
_MAX_RE = re.compile(r"(?i)(?:less than or equal to|at most|no more than|maximum(?: value)?(?: is| of)?|<=)\s*(-?\d+(?:\.\d+)?)")
_REQUIRED_MSG_RE = re.compile(
    r"(?i)required|can'?t be blank|may not be (?:null|blank|empty)|must not be (?:null|blank|empty)|is missing"
    r"|must be present|cannot be (?:null|empty|blank)|must be set"
)
_SECRET_RULE_RE = re.compile(r"(?i)(?:password|secret|passphrase)[^.]*(?:upper|lower|digit|number|special|symbol|char|length|long)")
_LENGTH_MSG_RE = re.compile(r"(?i)char|length|long|item|element|digit")
_DATE_PREFIX_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SEED_NUM_RE = re.compile(r"(\d+)\D*$")


def is_secret_field(name: str) -> bool:
    low = name.lower()
    return ("password" in low or "secret" in low or "passphrase" in low) and not low.endswith(("_id", "id"))


def strong_secret(seed: str) -> str:
    """A secret most password policies accept: long, mixed case, a digit and a symbol."""
    digits = "".join(ch for ch in seed if ch.isdigit())[-6:] or "2026"
    return f"Fx{digits}aZ9!qW7k"


def seed_number(seed: str) -> int:
    m = _SEED_NUM_RE.search(seed or "")
    return int(m.group(1)) if m else 1


def vary_value(value: Any, seed: str) -> Any:
    """Another value of the same kind for a field the server keeps unique: a later date, a suffixed text, a larger
    number. A value already carrying ``seed`` is left alone."""
    k = seed_number(seed)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return value + k
    if not isinstance(value, str):
        return value
    m = _DATE_PREFIX_RE.match(value)
    if m:
        import datetime as _dt

        try:
            day = _dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return value
        shifted = day - _dt.timedelta(days=k % 3000 + 1)
        return shifted.isoformat() + value[10:]
    tag = re.sub(r"[^a-z0-9]+", "-", seed.lower()).strip("-")
    if tag and tag in value:
        return value
    if "@" in value:
        local, _, domain = value.partition("@")
        return f"{local}-{tag}@{domain}"
    return f"{value[:40]}-{tag}" if value else tag


def id_shaped(value: Any, prop_schema: dict[str, Any] | None) -> bool:
    """``value`` fits an identifier field of this schema: digits for an integer, a uuid for a uuid string."""
    schema = prop_schema or {}
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        schema = schema["items"]
    stype = str(schema.get("type", "")).lower()
    text = str(value).strip()
    if not text:
        return False
    if stype in ("integer", "number"):
        return text.lstrip("-").isdigit()
    if str(schema.get("format", "")).lower() == "uuid":
        return bool(_UUID_RE.match(text))
    return True


def typed_reference(raw_id: str, prop_schema: dict[str, Any] | None) -> Any:
    """A real identifier in the shape the field takes: a one-element list for an array field."""
    schema = prop_schema or {}
    if str(schema.get("type", "")).lower() == "array":
        items = schema.get("items") if isinstance(schema.get("items"), dict) else None
        return [coerce_fk_value(raw_id, items)]
    return coerce_fk_value(raw_id, schema)


def unique_set_fields(error_body: Any, error_text: str = "") -> set[str]:
    """Fields a "must make a unique set" rule names (``The fields date, category must make a unique set.``)."""
    out: set[str] = set()
    texts = [error_text or ""] + [msg for _f, msg in _field_messages(error_body)]
    for text in texts:
        for m in _UNIQUE_SET_RE.finditer(text):
            out |= {f.strip() for f in m.group(1).replace(" and ", ",").split(",") if f.strip()}
    return out


def echoed_unique_fields(body: dict[str, Any], status: int | None, error_text: str) -> set[str]:
    """Body fields whose sent text the server echoes in a duplicate-value refusal (``named demo already exists``)."""
    if not isinstance(body, dict) or not (status == 409 or UNIQUE_VIOLATION_RE.search(error_text or "")):
        return set()
    return {k for k, v in body.items() if isinstance(v, str) and len(v) >= 3 and v in (error_text or "")}


def deep_error_repair(
    body: Any,
    error_body: Any,
    error_text: str,
    *,
    status: int | None,
    schema: dict[str, Any] | None,
    seed: str,
    pick_reference: Any = None,
) -> dict[str, Any] | None:
    """Repair a rejected body from what the server says, once per named field.

    Duplicate values (a field, a "unique set" of fields, or a sent value the refusal echoes) are varied; a bound
    (``greater than or equal to 30``) is met; a required field that is missing is filled from the schema, a reference
    from the owner's own records (``pick_reference(field, exclude)``); a reference the server says does not exist is
    replaced by another own record; a secret that fails the password policy gets a strong one. Error-envelope keys
    (``non_field_errors``) never become body fields. None when nothing changed."""
    if not isinstance(body, dict) or hal_errors(error_body):
        return None  # per-attribute HAL errors name links, not body fields: ``repair_hal_payload`` handles them
    props = schema.get("properties") if isinstance(schema, dict) and isinstance(schema.get("properties"), dict) else {}
    text = error_text or ""
    repaired = dict(body)
    changed = False

    def _set(name: str, value: Any) -> None:
        nonlocal changed
        if value is not None and repaired.get(name) != value:
            repaired[name] = value
            changed = True

    unique = (unique_violation_fields(error_body, text) | unique_set_fields(error_body, text)
              | echoed_unique_fields(body, status, text)) - NON_FIELD_ERROR_KEYS
    for name in unique:
        if name not in repaired:
            continue
        cur = repaired[name]
        ref = pick_reference(name, (cur,)) if pick_reference is not None and not isinstance(cur, str) else None
        _set(name, ref if ref is not None else vary_value(cur, seed))
    for name, msg in _field_messages(error_body):
        name = name.split(".")[0]
        if name in NON_FIELD_ERROR_KEYS or name in unique:
            continue
        prop = props.get(name) if isinstance(props.get(name), dict) else None
        cur = repaired.get(name)
        lo, hi = _MIN_RE.search(msg), _MAX_RE.search(msg)
        if is_secret_field(name) and (_SECRET_RULE_RE.search(msg) or "password" in msg.lower() or lo):
            _set(name, strong_secret(seed))
        elif (lo or hi) and _LENGTH_MSG_RE.search(msg):
            n = int(float((lo or hi).group(1)))  # type: ignore[union-attr]
            if isinstance(cur, str) and lo and len(cur) < n:
                _set(name, cur + "x" * (n - len(cur)))
            elif isinstance(cur, str) and hi and len(cur) > n:
                _set(name, cur[:n])
        elif lo or hi:
            bound = float((lo or hi).group(1))  # type: ignore[union-attr]
            num: Any = int(bound) if bound.is_integer() else bound
            _set(name, str(num) if isinstance(cur, str) else num)
        elif _MISSING_REF_RE.search(msg) and pick_reference is not None:
            _set(name, pick_reference(name, (cur,) if cur is not None else ()))
        elif name not in repaired and _REQUIRED_MSG_RE.search(msg) and (prop is not None or not props):
            ref = pick_reference(name, ()) if pick_reference is not None else None
            if ref is not None:
                _set(name, ref)
            elif prop is not None:
                _set(name, generate_payload(prop, seed=f"{seed}_{name}", required_only=False, max_optional=6))
    if _SECRET_RULE_RE.search(text):
        for name in list(repaired):
            if is_secret_field(name) and isinstance(repaired[name], str):
                _set(name, strong_secret(seed))
    return repaired if changed else None


def clone_nested_for_create(seed_body: dict[str, Any], cloned: dict[str, Any]) -> dict[str, Any]:
    """``cloned`` plus the record's nested objects and lists of objects (permissions, targets, line items), which a
    flat clone drops although many create handlers require them."""
    source = unwrap_object(seed_body) or {}
    out = dict(cloned)
    for k, v in source.items():
        if k in out or k.lower() in STRIP_CLONE_KEYS:
            continue
        if isinstance(v, dict) and v:
            out[k] = json_copy(v)
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            out[k] = json_copy(v[:3])
    return out


def json_copy(value: Any) -> Any:
    import copy

    return copy.deepcopy(value)


def hal_fill_missing(body: dict[str, Any], error_body: Any, schema: Any, seed: str) -> dict[str, Any] | None:
    """Deep payloads: a HAL error that names a blank or required plain attribute the body leaves out (``Name can't be
    blank``) gets a value: generated from the attribute's schema when declared, a text value when the operation
    declares no body schema at all. None when nothing applies."""
    props = schema.get("properties") if isinstance(schema, dict) else None
    out = dict(body)
    for attr, _ident, msg in hal_errors(error_body):
        if "." in attr or attr in out or not _MISSING_LINK_RE.search(msg):
            continue
        if isinstance(props, dict) and isinstance(props.get(attr), dict):
            value = generate_payload(props[attr], seed=f"{seed}_{attr}")
            out[attr] = value if value is not None else f"{attr}-{seed}"
        elif not props:
            out[attr] = f"{attr}-{seed}"
    return out if out != body else None
