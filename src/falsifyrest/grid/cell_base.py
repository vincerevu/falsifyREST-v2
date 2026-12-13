"""State of a cell executor and the path, query and mutation choices its experiments share."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.grid.primitives_support import (
    PREFERRED_EDIT_TEXT_FIELDS,
)
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Resource,
)
from falsifyrest.substrate.openapi import OpenAPISpec

# Query parameters that set a listing's page size, and the size asked for on listing channels.
PAGE_SIZE_PARAMS: frozenset[str] = frozenset(
    {"limit", "per_page", "perpage", "page_size", "pagesize", "size", "max_results", "maxresults"}
)
LARGE_PAGE_SIZE = 100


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
    ) -> None:
        self.client = client
        self.openapi = openapi
        self.runner = runner
        self.fixtures = fixtures
        self.identity = identity
        self.priors = priors or NamePriors(enabled=True)
        self.observer = observer or EffectObserver()
        self.disposable = disposable
        self._seq = 0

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
        """Return ``(method, [changes_dict, ...])`` covering distinct writable fields in schema."""
        current = resource.body if isinstance(resource.body, dict) else {}
        for method in methods:
            resolved = self.fixtures.resolve_update_op(resource.item_path, method=method)
            if resolved is None:
                continue
            chosen_method, _target_path, op = resolved
            if not isinstance(op.request_schema, dict):
                continue
            props = op.request_schema.get("properties")
            if not isinstance(props, dict):
                continue
            candidates: list[dict[str, Any]] = []
            ordered_props = sorted(
                props.items(),
                key=lambda kv: (0 if kv[0].lower() in PREFERRED_EDIT_TEXT_FIELDS else 1),
            )
            for prop_name, prop_schema in ordered_props:
                if len(candidates) >= max_fields:
                    break
                if not isinstance(prop_schema, dict) or prop_schema.get("readOnly"):
                    continue
                low_name = prop_name.lower()
                if low_name in ("id", "uuid", "_id"):
                    continue
                cur_val = current.get(prop_name)
                enum_vals = prop_schema.get("enum")
                ptype = prop_schema.get("type")
                if isinstance(enum_vals, list) and enum_vals:
                    alt = next((v for v in enum_vals if v != cur_val), enum_vals[0])
                    candidates.append({prop_name: alt})
                elif ptype == "boolean":
                    candidates.append({prop_name: not bool(cur_val)})
                elif ptype == "string" or (
                    ptype is None
                    and not low_name.endswith(("_id", "id", "_date", "date", "_qty", "qty", "_count", "_months", "cost"))
                ):
                    # Handle plain-string access/status fields whose schema omits explicit enum
                    if self.priors.is_access_control_field(prop_name) and isinstance(cur_val, str):
                        alt_val = "PUBLIC" if cur_val.upper() != "PUBLIC" else "PRIVATE"
                        candidates.append({prop_name: alt_val})
                    elif low_name in ("rowstatus", "status") and isinstance(cur_val, str):
                        alt_val = "ARCHIVED" if cur_val.upper() != "ARCHIVED" else "NORMAL"
                        candidates.append({prop_name: alt_val})
                    else:
                        candidates.append({prop_name: f"falsifyrest-canary-{prop_name}"})
            if candidates:
                return chosen_method, candidates
        return None, []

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
