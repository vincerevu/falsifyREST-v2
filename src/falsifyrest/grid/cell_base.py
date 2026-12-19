"""State of a cell executor and the path, query and mutation choices its experiments share."""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixture_payloads import is_fk_field
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.grid.primitives_support import (
    PREFERRED_EDIT_TEXT_FIELDS,
    CellMeasurement,
)
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Resource,
    access_signature,
    extract_collection_list,
)
from falsifyrest.substrate.openapi import OpenAPISpec

# Query parameters that set a listing's page size, and the size asked for on listing channels.
PAGE_SIZE_PARAMS: frozenset[str] = frozenset(
    {"limit", "per_page", "perpage", "page_size", "pagesize", "size", "max_results", "maxresults"}
)
LARGE_PAGE_SIZE = 100


_NUMBER_RE = re.compile(r"^-?\d+(?:[.,]\d+)?$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# String formats a free-text canary can never satisfy.
_NON_TEXT_FORMATS = frozenset(
    {"date", "date-time", "time", "duration", "uuid", "email", "uri", "url", "uri-reference", "hostname",
     "ipv4", "ipv6", "byte", "binary", "password", "color"}
)


def _is_free_text(value: Any) -> bool:
    """A field whose current value is prose, not a number, date, id, colour, URL, address, flag or structure."""
    if not isinstance(value, str):
        return value is None
    text = value.strip()
    return not any(
        rx.match(text) for rx in (_NUMBER_RE, _DATE_RE, _UUID_RE, _HEX_COLOR_RE, _URL_RE, _EMAIL_RE)
    )


def _accepts_text(prop_schema: dict[str, Any], cur_val: Any) -> bool:
    """A string field that takes arbitrary text, judged from its declared format/pattern and its current value."""
    fmt = str(prop_schema.get("format") or "").lower()
    if fmt in _NON_TEXT_FORMATS or prop_schema.get("pattern"):
        return False
    return _is_free_text(cur_val)


class CellExecutorBase:
    """State of a cell executor and the path, query and mutation choices its experiments share."""

    def __init__(
        self,
        *,
        client: HTTPClient,
        openapi: OpenAPISpec,
        runner: ExperimentRunner,
        fixtures: FixtureManager,
        identity: IdentityBinder,
        priors: NamePriors | None = None,
        observer: EffectObserver | None = None,
        disposable: bool = False,
        anchor_same_object: bool = False,
        dedicated_fixtures: bool = False,
        scope_flags: bool = False,
        revoke_grants: bool = False,
    ) -> None:
        self.client = client
        self.openapi = openapi
        self.runner = runner
        self.fixtures = fixtures
        self.identity = identity
        self.priors = priors or NamePriors(enabled=True)
        self.observer = observer or EffectObserver()
        self.disposable = disposable
        # P1: record on each measurement (and its anchor) which concrete objects it acted on, and the protection
        # status the owner's copy of each stated, so the adjudicator can tell a refusal of the treated object from a
        # refusal of a sibling.
        self.anchor_same_object = anchor_same_object
        # Side-effect safeguard: a destructive association control runs on a parent made for the cell only.
        self.dedicated_fixtures = dedicated_fixtures
        # ``grid.scope_flag_channels``: a listing omission is re-read with the scope-widening flags set true.
        self.scope_flags = scope_flags
        # ``grid.safe_revoke_grants``: a shared-parent grant sub-action is revoked once its trials are measured.
        self.revoke_grants = revoke_grants
        self._seq = 0

    def _with_objects(self, m: CellMeasurement, outcome: Any) -> CellMeasurement:
        """``m`` with the objects a fixture experiment (``outcome``) acted on (its anchor, if any, is about them)."""
        meta = getattr(outcome, "metadata", None) or {}
        instances = tuple(meta.get("instances") or ())
        if not self.anchor_same_object or not instances:
            return m
        return replace(m, instances=instances, instance_access=dict(meta.get("instance_access") or {}))

    def _with_read_object(self, m: CellMeasurement, resource: Resource, outcome: Any) -> CellMeasurement:
        """``m`` measured on ``resource`` itself: the owner's own copy from the control read when it is the object,
        else the body the resource was found with."""
        if not self.anchor_same_object or not resource.item_path:
            return m
        ctrl = getattr(outcome, "control_observation", None)
        body = resource.body
        if ctrl is not None and ctrl.is_2xx and isinstance(ctrl.body_json, dict) and extract_collection_list(
            ctrl.body_json
        ) is None:
            body = ctrl.body_json
        return replace(
            m,
            instances=(resource.item_path,),
            instance_access={resource.item_path: access_signature(body, resource.owner)},
        )

    def _next_id(self, label: str) -> str:
        self._seq += 1
        return f"cell:{label}:{self._seq}"

    def _resolve_listing_target(self, resource: Resource) -> tuple[str | None, Resource]:
        """Resolve the nearest GET collection path and owning resource (walking up embedded ancestors)."""
        if resource.collection_path and self.openapi.get("GET", resource.collection_path) is not None:
            return resource.collection_path, resource

        pool = self.fixtures.seed_pool
        cur = resource
        seen: set[str] = {cur.resource_id}
        for _ in range(4):
            if not cur.parent_id or cur.parent_id in seen:
                break
            seen.add(cur.parent_id)
            anc = None
            if pool is not None:
                # The parent path names the exact parent; an id alone can match objects of other kinds.
                anc = (pool.find_by_item_path(cur.parent_path) if cur.parent_path else None) or pool.find(cur.parent_id)
            if anc is None:
                break
            if anc.collection_path and self.openapi.get("GET", anc.collection_path) is not None:
                return anc.collection_path, anc
            cur = anc

        if resource.parent_path:
            parent_col = "/" + "/".join(resource.parent_path.strip("/").split("/")[:-1])
            if parent_col != "/" and self.openapi.get("GET", parent_col) is not None:
                return parent_col, resource
            return resource.parent_path, resource
        return resource.collection_path, resource

    def _large_page_query(self, path: str, query: dict[str, Any] | None) -> dict[str, Any] | None:
        """A page-size parameter asking a paginated listing for one large page (older objects are not cut off)."""
        op = self.openapi.match_path("GET", path)
        if op is None:
            return None
        for qp in op.query_params:
            name = str(qp.get("name", ""))
            if name.lower() in PAGE_SIZE_PARAMS and name not in (query or {}):
                return {name: LARGE_PAGE_SIZE}
        return None

    def _find_owner_query_param(self, collection_path: str) -> str | None:
        op = self.openapi.match_path("GET", collection_path)
        if op is None:
            return None
        for qp in op.query_params:
            name = str(qp.get("name", ""))
            if self.priors.is_owner_query_param(name):
                return name
        return None

    def _find_include_query_param(self, parent_path: str) -> str | None:
        op = self.openapi.match_path("GET", parent_path)
        if op is None:
            return None
        for qp in op.query_params:
            name = str(qp.get("name", ""))
            if name.lower() in ("include", "expand", "embed", "with"):
                return name
        return None

    def _fill_declared_path(self, template: str, resource: Resource) -> str | None:
        out = template
        if "{id}" in out:
            out = out.replace("{id}", resource.resource_id)
        if "{parentId}" in out:
            if not resource.parent_id:
                return None
            out = out.replace("{parentId}", resource.parent_id)
        if "{" in out:
            return None
        return out

    def _fill_lifecycle_path(self, template: str, resource_id: str, member_principal: str) -> str:
        out = template
        for token in ("{id}", "{docId}", "{projectId}", "{resourceId}"):
            out = out.replace(token, resource_id)
        for token in ("{userId}", "{memberId}", "{principal}"):
            out = out.replace(token, member_principal)
        return out

    def pick_write_mutations(
        self,
        resource: Resource,
        *,
        max_fields: int = 4,
        methods: tuple[str, ...] = ("PATCH", "PUT", "POST"),
    ) -> tuple[str | None, list[dict[str, Any]]]:
        """Return ``(method, [changes_dict, ...])`` covering distinct writable fields in schema. Fields are tried
        in order: text, enum and flag fields, then numbers, then untyped ones; an untyped field holding a
        structure only when nothing else exists. Fields the server refused for this operation are skipped."""
        current = resource.body if isinstance(resource.body, dict) else {}
        pool = self.fixtures.seed_pool
        known_stems = set(pool.stems().keys()) if pool is not None else set()
        for method in methods:
            resolved = self.fixtures.resolve_update_op(resource.item_path, method=method)
            if resolved is None:
                continue
            chosen_method, _target_path, op = resolved
            props = op.request_schema.get("properties") if isinstance(op.request_schema, dict) else None
            if not isinstance(props, dict):
                continue
            rejected = self.fixtures.rejected_write_fields(op.key)
            buckets: dict[str, list[dict[str, Any]]] = {"known": [], "numeric": [], "unknown": [], "last": []}
            ordered_props = sorted(
                props.items(),
                key=lambda kv: (0 if kv[0].lower() in PREFERRED_EDIT_TEXT_FIELDS else 1),
            )
            for prop_name, prop_schema in ordered_props:
                if not isinstance(prop_schema, dict) or prop_schema.get("readOnly") or prop_name in rejected:
                    continue
                if prop_name.lower() in ("id", "uuid", "_id"):
                    continue
                hit = self._write_candidate(prop_name, prop_schema, current.get(prop_name), known_stems)
                if hit is not None:
                    buckets[hit[0]].append({prop_name: hit[1]})
            candidates = (buckets["known"] + buckets["numeric"] + buckets["unknown"] or buckets["last"])[:max_fields]
            if candidates:
                return chosen_method, candidates
        return None, []

    def _write_candidate(
        self, prop_name: str, prop_schema: dict[str, Any], cur_val: Any, known_stems: set[str]
    ) -> tuple[str, Any] | None:
        """``(bucket, new value)`` for one writable field, judged from its declared type, format and value."""
        low_name = prop_name.lower()
        enum_vals = prop_schema.get("enum")
        ptype = prop_schema.get("type")
        id_like = low_name.endswith(("_id", "id"))
        if isinstance(enum_vals, list) and enum_vals:
            return "known", next((v for v in enum_vals if v != cur_val), enum_vals[0])
        if ptype == "boolean" or (ptype is None and isinstance(cur_val, bool)):
            return "known", not bool(cur_val)
        if ptype in ("integer", "number") or (ptype is None and isinstance(cur_val, (int, float))):
            # A number that names another record is a reference, not a value: changing it is FK injection.
            if is_fk_field(prop_name, {**prop_schema, "type": ptype or "integer"}, known_stems):
                return None
            if not isinstance(cur_val, (int, float)) or isinstance(cur_val, bool):
                return None
            maximum = prop_schema.get("maximum")
            bumped = cur_val + 1
            return "numeric", cur_val - 1 if isinstance(maximum, (int, float)) and bumped > maximum else bumped
        if ptype not in ("string", None) or id_like:
            return None
        if _accepts_text(prop_schema, cur_val):
            # Plain-string access/status fields whose schema omits an explicit enum
            if self.priors.is_access_control_field(prop_name) and isinstance(cur_val, str):
                return "known", "PUBLIC" if cur_val.upper() != "PUBLIC" else "PRIVATE"
            if low_name.endswith("status") and isinstance(cur_val, str) and cur_val.upper() != "ARCHIVED":
                return "known", "ARCHIVED"
            self._seq += 1
            bucket = "known" if (ptype == "string" or isinstance(cur_val, str)) else "unknown"
            return bucket, f"falsifyrest-canary-{prop_name}-{self._seq}"
        if isinstance(cur_val, (list, dict)) and not prop_schema.get("format"):
            self._seq += 1
            return "last", f"falsifyrest-canary-{prop_name}-{self._seq}"
        return None

    def _pick_write_mutation(self, resource: Resource) -> tuple[str | None, dict[str, Any]]:
        method, mutations = self.pick_write_mutations(resource, max_fields=1)
        return (method, mutations[0]) if method and mutations else (None, {})

    def _find_access_field_plan(self, resource: Resource) -> tuple[str, Any, Any] | None:
        schemas: list[dict[str, Any]] = []
        for method in ("PATCH", "PUT"):
            op = self.openapi.match_path(method, resource.item_path)
            if op and isinstance(op.request_schema, dict):
                schemas.append(op.request_schema)
        for schema in schemas:
            props = schema.get("properties")
            if not isinstance(props, dict):
                continue
            for fname, fschema in props.items():
                if not isinstance(fschema, dict) or fschema.get("readOnly"):
                    continue
                enum_vals = fschema.get("enum")
                if isinstance(enum_vals, list) and len(enum_vals) >= 2:
                    opens = [v for v in enum_vals if isinstance(v, str) and self.priors.classify_access_enum_value(v) == "OPEN"]
                    rests = [v for v in enum_vals if isinstance(v, str) and self.priors.classify_access_enum_value(v) == "RESTRICTED"]
                    if len(opens) == 1 and len(rests) == 1:
                        return fname, opens[0], rests[0]
                if fschema.get("type") == "boolean" and self.priors.is_access_control_field(fname):
                    if "private" in fname.lower():
                        return fname, False, True
                    return fname, True, False
        return None
