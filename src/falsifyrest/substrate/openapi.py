"""OpenAPI 3.x loader, local $ref dereferencer, path matcher, and payload generator."""
from __future__ import annotations

import json
import re
import struct
import zlib
from pathlib import Path
from typing import Any

import yaml

from falsifyrest.priors.vocabulary import NUMERIC_NAME_SUFFIXES
from falsifyrest.substrate.models import Operation

_HTTP_METHODS = ("get", "post", "put", "patch", "delete")
_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")


def _resolve_pointer(doc: dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        return {}
    current: Any = doc
    for part in ref[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and key in current:
            current = current[key]
        else:
            return {}
    return current


def deref(doc: dict[str, Any], node: Any, *, _seen: frozenset[str] = frozenset(), _depth: int = 0) -> Any:
    """Resolve local JSON pointer ``$ref`` and merge ``allOf`` schemas safely."""
    if _depth > 20:
        # Preserve the node's type at the recursion bound. Returning {} for every node
        # corrupts scalars -- notably the strings inside a "required" list, which then
        # becomes a list of dicts and breaks every consumer downstream.
        if isinstance(node, dict):
            return {}
        if isinstance(node, list):
            return []
        return node
    if isinstance(node, list):
        return [deref(doc, item, _seen=_seen, _depth=_depth + 1) for item in node]
    if not isinstance(node, dict):
        return node

    if "$ref" in node and isinstance(node["$ref"], str):
        ref = node["$ref"]
        if ref in _seen:
            return {}
        target = _resolve_pointer(doc, ref)
        resolved = deref(doc, target, _seen=_seen | {ref}, _depth=_depth + 1)
        if isinstance(resolved, dict):
            siblings = {k: deref(doc, v, _seen=_seen, _depth=_depth + 1) for k, v in node.items() if k != "$ref"}
            return {**resolved, **siblings}
        return resolved

    out = {k: deref(doc, v, _seen=_seen, _depth=_depth + 1) for k, v in node.items()}

    if "allOf" in out and isinstance(out["allOf"], list):
        merged: dict[str, Any] = {}
        merged_props: dict[str, Any] = {}
        merged_req: list[str] = []
        for sub in out["allOf"]:
            if not isinstance(sub, dict):
                continue
            for k, v in sub.items():
                if k == "properties" and isinstance(v, dict):
                    merged_props.update(v)
                elif k == "required" and isinstance(v, list):
                    for req in v:
                        if req not in merged_req:
                            merged_req.append(req)
                else:
                    merged[k] = v
        for k, v in out.items():
            if k == "allOf":
                continue
            if k == "properties" and isinstance(v, dict):
                merged_props.update(v)
            elif k == "required" and isinstance(v, list):
                for req in v:
                    if req not in merged_req:
                        merged_req.append(req)
            else:
                merged[k] = v
        if merged_props:
            merged["properties"] = merged_props
            merged.setdefault("type", "object")
        if merged_req:
            merged["required"] = merged_req
        return merged

    return out


def _effective_requires_auth(doc: dict[str, Any], op_raw: dict[str, Any]) -> bool | None:
    """Interpret OpenAPI 3.x security requirements strictly.

    - ``True``: non-empty security list with no ``{}`` optional-auth entry.
    - ``False``: explicit ``[]`` or contains ``{}`` (anonymous explicitly allowed).
    - ``None``: neither operation nor root declares ``security``.
    """
    if "security" in op_raw:
        sec = op_raw["security"]
    elif "security" in doc:
        sec = doc["security"]
    else:
        return None
    if not isinstance(sec, list):
        return None
    if len(sec) == 0:
        return False
    return not any(isinstance(entry, dict) and len(entry) == 0 for entry in sec)


# Share of all operations one security requirement list must cover to count as the spec-wide default.
DEFAULT_SECURITY_MIN_SHARE = 0.9


def _security_signature(doc: dict[str, Any], op_raw: dict[str, Any]) -> tuple[Any, ...]:
    """The operation's effective security requirement list, order-free; ``()`` stands for an anonymous ``{}`` entry
    and an empty tuple for no or an empty declaration."""
    sec = op_raw["security"] if "security" in op_raw else doc.get("security")
    if not isinstance(sec, list):
        return ()
    entries = []
    for entry in sec:
        if not isinstance(entry, dict):
            continue
        entries.append(tuple(sorted((str(k), tuple(sorted(map(str, v or ())))) for k, v in entry.items())))
    return tuple(sorted(set(entries)))


def _extract_request_body(doc: dict[str, Any], container: dict[str, Any] | None) -> tuple[dict[str, Any] | None, str]:
    """Extract request body schema and media type (preferring JSON, falling back to multipart/form)."""
    if not isinstance(container, dict):
        return None, "application/json"
    resolved = deref(doc, container)
    content = resolved.get("content")
    if not isinstance(content, dict):
        return None, "application/json"
    for preferred in ("json", "multipart/form-data", "x-www-form-urlencoded"):
        for media_type, media_obj in content.items():
            if preferred in media_type.lower() and isinstance(media_obj, dict) and "schema" in media_obj:
                schema = deref(doc, media_obj["schema"])
                if isinstance(schema, dict):
                    return schema, media_type
    return None, "application/json"


def _extract_json_schema(doc: dict[str, Any], container: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(container, dict):
        return None
    resolved = deref(doc, container)
    content = resolved.get("content")
    if not isinstance(content, dict):
        return None
    for media_type, media_obj in content.items():
        if "json" in media_type.lower() and isinstance(media_obj, dict) and "schema" in media_obj:
            schema = deref(doc, media_obj["schema"])
            return schema if isinstance(schema, dict) else None
    return None


def _extract_2xx_response_schema(doc: dict[str, Any], op_raw: dict[str, Any]) -> dict[str, Any] | None:
    responses = op_raw.get("responses")
    if not isinstance(responses, dict):
        return None
    for code in ("200", "201", "202", "2xx"):
        if code in responses:
            schema = _extract_json_schema(doc, responses[code])
            if schema is not None:
                return schema
    for code, resp_obj in responses.items():
        if str(code).startswith("2"):
            schema = _extract_json_schema(doc, resp_obj)
            if schema is not None:
                return schema
    return None


def match_trailing_slash(path: str, template: str | None) -> str:
    """Align trailing slash of a concrete ``path`` with its OpenAPI ``template``."""
    if not template or path == "/":
        return path
    if template.endswith("/") and not path.endswith("/"):
        return f"{path}/"
    if not template.endswith("/") and path.endswith("/"):
        return path.rstrip("/")
    return path


def _compile_path_regex(template: str) -> tuple[re.Pattern[str], int]:
    """Compile an OpenAPI path template to a regex and specificity score (static segments count)."""
    parts = [p for p in template.strip("/").split("/") if p]
    static_count = 0
    regex_parts: list[str] = []
    for part in parts:
        if _PATH_PARAM_RE.fullmatch(part):
            regex_parts.append(r"[^/]+")
        elif "{" in part and "}" in part:
            escaped = _PATH_PARAM_RE.sub(r"[^/]+", re.escape(part).replace(r"\{", "{").replace(r"\}", "}"))
            regex_parts.append(escaped)
        else:
            static_count += 1
            regex_parts.append(re.escape(part))
    pattern = re.compile("^/" + "/".join(regex_parts) + "/?$") if regex_parts else re.compile("^/?$")
    return pattern, static_count


class OpenAPISpec:
    """Parsed OpenAPI 3.x document with operation lookup and payload synthesis."""

    def __init__(self, raw: dict[str, Any], *, trust_security: bool = True) -> None:
        version = str(raw.get("openapi", ""))
        if not version.startswith("3."):
            raise ValueError(f"OpenAPI 3.x document required, got openapi={version!r}")
        self.raw = raw
        # An untrusted spec's security declarations are unknown (None), never a requirement or a waiver.
        self.trust_security = trust_security
        self.operations: list[Operation] = []
        self._by_key: dict[str, Operation] = {}
        self._matchers: list[tuple[str, re.Pattern[str], int, int, Operation]] = []
        self._parse_operations()

    def _parse_operations(self) -> None:
        paths = self.raw.get("paths")
        if not isinstance(paths, dict):
            return
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            resolved_path_item = deref(self.raw, path_item)
            path_level_params = resolved_path_item.get("parameters") or []
            for method in _HTTP_METHODS:
                op_raw = resolved_path_item.get(method)
                if not isinstance(op_raw, dict):
                    continue
                op_params = [*path_level_params, *(op_raw.get("parameters") or [])]
                resolved_params = [deref(self.raw, p) for p in op_params if isinstance(p, dict)]
                query_params = tuple(
                    p for p in resolved_params if isinstance(p, dict) and p.get("in") == "query" and p.get("name")
                )
                path_params = tuple(_PATH_PARAM_RE.findall(path))
                req_schema, req_media_type = _extract_request_body(self.raw, op_raw.get("requestBody"))
                resp_schema = _extract_2xx_response_schema(self.raw, op_raw)
                op = Operation(
                    method=method.upper(),
                    path=path,
                    operation_id=op_raw.get("operationId"),
                    summary=str(op_raw.get("summary") or op_raw.get("description") or ""),
                    requires_auth=_effective_requires_auth(self.raw, op_raw) if self.trust_security else None,
                    path_params=path_params,
                    query_params=query_params,
                    request_schema=req_schema,
                    request_media_type=req_media_type,
                    response_schema=resp_schema,
                    raw=op_raw,
                )
                self.operations.append(op)
                self._by_key[op.key] = op
                regex, static_count = _compile_path_regex(path)
                self._matchers.append((op.method, regex, static_count, len(path_params), op))
        # Most specific first: more static segments, fewer path parameters.
        self._matchers.sort(key=lambda item: (-item[2], item[3], item[4].path))

    def get(self, method: str, path: str) -> Operation | None:
        m = method.upper()
        exact = self._by_key.get(f"{m} {path}")
        if exact is not None:
            return exact
        if path != "/":
            alt = path.rstrip("/") if path.endswith("/") else f"{path.rstrip('/')}/"
            return self._by_key.get(f"{m} {alt}")
        return None

    def default_security_keys(self, min_share: float = DEFAULT_SECURITY_MIN_SHARE) -> frozenset[str]:
        """Keys of the operations whose security requirement is the spec-wide default.

        The default is one requirement list, with no anonymous ``{}`` alternative, carried (stated on the operation
        or inherited from the root) by at least ``min_share`` of all operations. Such a list is what a generator
        repeats from the framework's default authentication classes; it does not say which operations the server
        actually protects. Empty when the spec is untrusted or no list is that dominant.
        """
        if not self.trust_security or not self.operations:
            return frozenset()
        lists = {op.key: _security_signature(self.raw, op.raw) for op in self.operations}
        counts: dict[tuple[Any, ...], int] = {}
        for sig in lists.values():
            if sig:
                counts[sig] = counts.get(sig, 0) + 1
        if not counts:
            return frozenset()
        dominant, n = max(counts.items(), key=lambda kv: kv[1])
        if () in dominant or n < min_share * len(self.operations):
            return frozenset()
        return frozenset(k for k, sig in lists.items() if sig == dominant)

    def operations_by_method(self, method: str) -> list[Operation]:
        target = method.upper()
        return [op for op in self.operations if op.method == target]

    def match_path(self, method: str, concrete_path: str) -> Operation | None:
        clean_path = concrete_path.split("?", 1)[0]
        target = method.upper()
        exact = self._by_key.get(f"{target} {clean_path}")
        if exact is not None:
            return exact
        for op_method, regex, _static, _params, op in self._matchers:
            if op_method == target and regex.match(clean_path):
                return op
        return None

    def path_param_enum_values(self, op: Operation) -> dict[str, list[str]]:
        """Return OpenAPI-declared ``enum``, ``example`` and ``default`` scalar values for path parameters of ``op``."""
        return self.declared_param_values(op, "path")

    def declared_param_values(self, op: Operation, location: str) -> dict[str, list[str]]:
        """Scalar values the spec declares for ``op``'s parameters in ``location`` (``path`` or ``query``).

        Sources, in order: ``enum``, ``example``/``default`` on the parameter or its schema, the members of
        ``examples``, and the ``enum`` of array ``items``."""
        paths = self.raw.get("paths")
        if not isinstance(paths, dict):
            return {}
        path_item = deref(self.raw, paths.get(op.path) or {})
        raw_params = [*(path_item.get("parameters") or []), *(op.raw.get("parameters") or [])]
        out: dict[str, list[str]] = {}

        def _scalar(v: Any) -> str | None:
            if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip():
                return str(v).strip()
            return None

        for p in raw_params:
            rp = deref(self.raw, p) if isinstance(p, dict) else {}
            if not isinstance(rp, dict) or rp.get("in") != location:
                continue
            pname = str(rp.get("name", "")).strip()
            raw_schema = rp.get("schema")
            schema: dict[str, Any] = deref(self.raw, raw_schema) if isinstance(raw_schema, dict) else {}
            if not isinstance(schema, dict):
                schema = {}
            vals: list[str] = []
            found: list[Any] = []
            for enum_src in (schema, schema.get("items") if isinstance(schema.get("items"), dict) else {}):
                enum_list = enum_src.get("enum") if isinstance(enum_src, dict) else None
                if isinstance(enum_list, list):
                    found.extend(enum_list)
            for ex_key in ("example", "default"):
                found.append(rp.get(ex_key) if ex_key in rp else schema.get(ex_key))
            examples = rp.get("examples")
            if isinstance(examples, dict):
                found.extend(ex.get("value") if isinstance(ex, dict) else ex for ex in examples.values())
            for v in found:
                sv = _scalar(v)
                if sv is not None and sv not in vals:
                    vals.append(sv)
            if pname and vals:
                out[pname] = vals
        return out

    def extract_path_params(self, template: str, concrete_path: str) -> dict[str, str]:
        """Extract parameter values from ``concrete_path`` matching ``template``."""
        t_parts = [p for p in template.strip("/").split("/") if p]
        c_parts = [p for p in concrete_path.split("?", 1)[0].strip("/").split("/") if p]
        if len(t_parts) != len(c_parts):
            return {}
        extracted: dict[str, str] = {}
        for t_seg, c_seg in zip(t_parts, c_parts, strict=True):
            m = _PATH_PARAM_RE.fullmatch(t_seg)
            if m:
                extracted[m.group(1)] = c_seg
            elif t_seg != c_seg:
                return {}
        return extracted


def load_openapi(source: str | Path | dict[str, Any], *, trust_security: bool = True) -> OpenAPISpec:
    """Load an OpenAPI 3.x spec from a JSON/YAML file path or raw dict."""
    if isinstance(source, dict):
        return OpenAPISpec(source, trust_security=trust_security)
    path = Path(source)
    if not path.is_file():
        raise FileNotFoundError(f"OpenAPI spec file not found: {path}")
    text = path.read_text(encoding="utf-8")
    doc = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError(f"OpenAPI spec must decode to a JSON/YAML object: {path}")
    return OpenAPISpec(doc, trust_security=trust_security)


def _non_empty_fields(props: dict[str, Any]) -> set[str]:
    return {
        name
        for name, ps in props.items()
        if isinstance(ps, dict) and not ps.get("readOnly") and int(ps.get("minLength", 0) or 0) >= 1
    }


def _is_nested_object(prop_schema: Any) -> bool:
    """An object with its own properties, or an array of such objects."""
    if not isinstance(prop_schema, dict):
        return False
    if prop_schema.get("type") == "array":
        prop_schema = prop_schema.get("items")
        if not isinstance(prop_schema, dict):
            return False
    return isinstance(prop_schema.get("properties"), dict) and bool(prop_schema["properties"])


def generate_payload(
    schema: dict[str, Any] | None,
    *,
    overrides: dict[str, Any] | None = None,
    seed: str = "sample",
    required_only: bool = False,
    max_optional: int = 8,
    _depth: int = 0,
) -> Any:
    """Deterministically synthesize a schema-valid JSON value from a dereferenced OpenAPI schema."""
    if schema is None or _depth > 8:
        return {}
    if not isinstance(schema, dict):
        return None

    for union_key in ("oneOf", "anyOf"):
        variants = schema.get(union_key)
        if isinstance(variants, list) and variants:
            non_null = [v for v in variants if isinstance(v, dict) and v.get("type") != "null"]
            chosen = non_null[0] if non_null else variants[0]
            return generate_payload(
                chosen,
                overrides=overrides,
                seed=seed,
                required_only=required_only,
                _depth=_depth + 1,
            )

    if "default" in schema and not overrides:
        return schema["default"]
    if "example" in schema and not overrides:
        return schema["example"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]

    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        non_null = [t for t in schema_type if t != "null"]
        schema_type = non_null[0] if non_null else "string"
    if schema_type is None and "properties" in schema:
        schema_type = "object"
    if schema_type is None and "items" in schema:
        schema_type = "array"

    if schema_type == "object":
        props = schema.get("properties")
        if not isinstance(props, dict):
            return dict(overrides) if overrides else {}
        # JSON Schema defines "required" as an array of strings; tolerate malformed specs.
        required = {r for r in (schema.get("required") or []) if isinstance(r, str)}
        if required_only and not required:
            # No declared list: a field that may not be empty (minLength >= 1) is the spec's own "required".
            required = _non_empty_fields(props)
        include_optional = (not required_only or not required) and len(props) <= max_optional
        result: dict[str, Any] = {}
        for prop_name, prop_schema in props.items():
            if isinstance(prop_schema, dict) and prop_schema.get("readOnly"):
                continue
            if required_only and prop_name not in required and _is_nested_object(prop_schema):
                # Optional nested objects are mostly links to other records (owner, created_by); a synthetic
                # one only gives the server something to reject.
                continue
            if overrides and prop_name in overrides:
                result[prop_name] = overrides[prop_name]
            elif prop_name in required or include_optional:
                result[prop_name] = generate_payload(
                    prop_schema if isinstance(prop_schema, dict) else {},
                    seed=f"{seed}_{prop_name}",
                    required_only=required_only,
                    _depth=_depth + 1,
                )
        if overrides:
            for k, v in overrides.items():
                result.setdefault(k, v)
        return result

    if schema_type == "array":
        items = schema.get("items")
        item_val = generate_payload(items if isinstance(items, dict) else {}, seed=seed, _depth=_depth + 1)
        return [item_val] if item_val is not None else []

    if schema_type == "integer":
        minimum = schema.get("minimum")
        return int(minimum) if isinstance(minimum, (int, float)) else 1

    if schema_type == "number":
        minimum = schema.get("minimum")
        return float(minimum) if isinstance(minimum, (int, float)) else 1.0

    if schema_type == "boolean":
        return True

    # Default: string with format awareness (and basic untyped field-name fallback)
    if schema_type is None:
        low_seed = seed.lower()
        if low_seed.endswith("_date") or low_seed.endswith("date"):
            return "2026-01-01"
        if low_seed.endswith(NUMERIC_NAME_SUFFIXES):
            return 1
    fmt = str(schema.get("format", "")).lower()
    if fmt == "email":
        return f"{seed}@example.test"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "date":
        return "2026-01-01"
    if fmt in ("uri", "url"):
        return f"https://example.test/{seed}"
    if fmt == "password":
        return "TestPass!2026"
    if fmt == "time":
        return "12:00:00"
    if fmt in ("decimal", "float", "double"):
        return "1"
    min_len = int(schema.get("minLength", 0) or 0)
    value = f"{seed}-val"
    if len(value) < min_len:
        value = value + ("x" * (min_len - len(value)))
    max_len = schema.get("maxLength")
    if isinstance(max_len, int) and max_len > 0:
        value = value[:max_len]
    return value


def _tiny_png() -> bytes:
    """A valid 1x1 PNG, for upload fields that servers decode as images."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00\xff")) + chunk(b"IEND", b"")


_TINY_PNG = _tiny_png()


def generate_multipart(
    schema: dict[str, Any] | None,
    *,
    seed: str = "sample",
    required_only: bool = True,
) -> tuple[dict[str, str], dict[str, tuple[str, bytes, str]]]:
    """Synthesize ``(form_data, files)`` for a ``multipart/form-data`` OpenAPI schema.

    When ``required_only`` is True (default), optional non-file fields are omitted so
    strict servers do not reject synthetic values for optional foreign keys or enums.
    """
    data: dict[str, str] = {}
    files: dict[str, tuple[str, bytes, str]] = {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    required_raw = schema.get("required") if isinstance(schema, dict) else None
    required_set = set(required_raw) if isinstance(required_raw, list) else set()
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            if not isinstance(prop_schema, dict) or prop_schema.get("readOnly"):
                continue
            fmt = str(prop_schema.get("format", "")).lower()
            if fmt in ("binary", "byte") or prop_name.lower() in ("file", "upload", "blob", "attachment"):
                low_name = f"{prop_name} {prop_schema.get('description', '')}".lower()
                if any(w in low_name for w in ("image", "photo", "picture", "avatar", "logo", "icon", "thumbnail")):
                    files[prop_name] = (f"{seed}.png", _TINY_PNG, "image/png")
                else:
                    files[prop_name] = (f"{seed}.txt", f"falsifyrest-upload-{seed}".encode(), "text/plain")
            elif not required_only or prop_name in required_set:
                val = generate_payload(prop_schema, seed=f"{seed}_{prop_name}")
                if val is not None and not isinstance(val, (dict, list)):
                    data[prop_name] = str(val)
    if not files:
        files["file"] = (f"{seed}.txt", f"falsifyrest-upload-{seed}".encode(), "text/plain")
    return data, files
