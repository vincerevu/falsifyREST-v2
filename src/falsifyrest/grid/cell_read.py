"""Read cells over every channel: item, listing, owner-filtered listing and included relations."""
from __future__ import annotations

from typing import Any

from falsifyrest.grid.axes import (
    Cell,
    CellOutcome,
    Channel,
    DeclaredChannel,
)
from falsifyrest.grid.cell_base import CellExecutorBase
from falsifyrest.grid.primitives_support import (
    CellMeasurement,
    extract_matched_listing_item,
    extract_object_keys,
    looks_paginated_truncated,
)
from falsifyrest.grounding.scope_flags import scope_widening_params
from falsifyrest.grounding.seed_binding import field_token_name
from falsifyrest.substrate.models import (
    Anchor,
    Resource,
    ScopeEvidenceSource,
    unwrap_object,
)


class ReadCells(CellExecutorBase):
    """Read cells over every channel: item, listing, owner-filtered listing and included relations."""

    def _execute_read_channel(
        self,
        cell: Cell,
        *,
        resource: Resource,
        actor_name: str,
        declared_channels: dict[str, DeclaredChannel],
    ) -> CellMeasurement:
        path: str | None = None
        query: dict[str, Any] | None = None
        is_listing_channel = False
        target_resource = resource

        if cell.channel == Channel.BY_ID.value:
            path = resource.item_path
        elif cell.channel == Channel.LISTING.value:
            path, target_resource = self._resolve_listing_target(resource)
            if path:
                is_listing_channel = True
        elif cell.channel == Channel.OWNER_FILTER.value:
            if resource.collection_path:
                param = self._find_owner_query_param(resource.collection_path)
                owner_id = self.identity.verify(resource.owner)
                if param and owner_id:
                    path = resource.collection_path
                    query = {param: owner_id.principal}
                    is_listing_channel = True
        elif cell.channel == Channel.PARENT_EMBED.value:
            path = resource.parent_path
            is_listing_channel = True
        elif cell.channel == Channel.INCLUDE.value:
            if resource.parent_path:
                inc_param = self._find_include_query_param(resource.parent_path)
                child_seg = resource.operation_path.strip("/").split("/")[-2] if "/" in resource.operation_path else ""
                if inc_param and child_seg:
                    path = resource.parent_path
                    query = {inc_param: child_seg}
        elif cell.channel in declared_channels:
            decl = declared_channels[cell.channel]
            path = self._fill_declared_path(decl.path_template, resource)
            query = _fill_declared_query(decl.query, resource) if decl.query else None
            if decl.query and query is None:
                path = None  # the object lacks the field a per-object query value names

        if not path:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="CHANNEL_UNAVAILABLE")

        use_collection_mode = (
            cell.channel in (Channel.LISTING.value, Channel.OWNER_FILTER.value)
            or cell.channel in declared_channels
        )
        return self.measure_read_at(
            cell,
            actor_name=actor_name,
            target_resource=target_resource,
            path=path,
            query=query,
            is_listing_channel=is_listing_channel,
            collection_mode=use_collection_mode,
        )

    def measure_read_at(
        self,
        cell: Cell,
        *,
        actor_name: str,
        target_resource: Resource,
        path: str,
        query: dict[str, Any] | None,
        is_listing_channel: bool,
        collection_mode: bool,
    ) -> CellMeasurement:
        """Owner control then repeated tester reads of ``path``: SHOWN, WITHHELD (refusal or omission) or
        UNAVAILABLE."""
        use_collection_mode = collection_mode
        page = self._large_page_query(path, query) if is_listing_channel else None
        outcome = self.runner.run_read(
            resource=target_resource,
            tester=actor_name,
            path=path,
            query=query,
            repetitions=2,
            collection_mode=use_collection_mode,
            tag=f"cell:{cell.channel}:{cell.actor_slot.value}",
            extra_query=page,
        )
        ctrl = outcome.control_observation
        if page and ctrl is not None and ctrl.status_code in (400, 422):
            # The server rejected the page size: measure the default page instead.
            outcome = self.runner.run_read(
                resource=target_resource,
                tester=actor_name,
                path=path,
                query=query,
                repetitions=2,
                collection_mode=use_collection_mode,
                tag=f"cell:{cell.channel}:{cell.actor_slot.value}",
            )
        matched_op = self.openapi.match_path("GET", path)
        op_key = matched_op.key if matched_op else f"GET {path}"
        measured = self._read_measurement(
            cell,
            actor_name=actor_name,
            outcome=outcome,
            op_key=op_key,
            target_resource=target_resource,
            query=query,
            is_listing_channel=is_listing_channel,
        )
        return self._with_read_object(measured, target_resource, outcome)

    def _read_measurement(
        self,
        cell: Cell,
        *,
        actor_name: str,
        outcome: Any,
        op_key: str,
        target_resource: Resource,
        query: dict[str, Any] | None,
        is_listing_channel: bool,
    ) -> CellMeasurement:
        """SHOWN when the tester reproduced the owner's read, WITHHELD on repeated refusal or listing omission."""
        control_keys = (
            extract_object_keys(outcome.control_observation.body_json)
            if outcome.control_observation is not None and outcome.control_observation.is_json
            else frozenset()
        )

        if outcome.reproduced_effect:
            matched_keys, matched_str_keys = (
                extract_matched_listing_item(outcome.treatment_observations, target_resource.resource_id)
                if is_listing_channel
                else (frozenset(), frozenset())
            )
            return CellMeasurement(
                cell=cell,
                actor=actor_name,
                outcome=CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail=f"SHOWN_VIA_{cell.channel}",
                query=dict(query) if query else {},
                control_keys=control_keys,
                matched_item_keys=matched_keys,
                matched_item_string_keys=matched_str_keys,
            )

        if outcome.reproduced_denial:
            refusal_statuses = tuple(o.status_code for o in outcome.treatment_observations if o.status_code is not None)
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=op_key,
                actor=actor_name,
                statuses=refusal_statuses,
                detail=f"Denied repeatedly on {cell.channel}",
            )
            return CellMeasurement(
                cell=cell,
                actor=actor_name,
                outcome=CellOutcome.WITHHELD,
                anchor=anchor,
                statuses=refusal_statuses,
                detail="DENIED_REPRODUCED",
                control_keys=control_keys,
            )

        omitted = self._listing_omission(
            cell, actor_name=actor_name, outcome=outcome, op_key=op_key, target_resource=target_resource
        ) if is_listing_channel else None
        if omitted is not None:
            return omitted

        return CellMeasurement(
            cell=cell,
            actor=actor_name,
            outcome=CellOutcome.UNAVAILABLE,
            statuses=outcome.treatment_statuses,
            detail=outcome.reason or outcome.status,
        )

    def _listing_omission(
        self, cell: Cell, *, actor_name: str, outcome: Any, op_key: str, target_resource: Resource
    ) -> CellMeasurement | None:
        """WITHHELD when the owner's listing showed the record and the tester's valid listings omit it."""
        # Listing omission: owner's listing showed the resource (control_ok=True),
        # while tester received valid 2xx responses that omit the resource.
        # Guard: if tester's listing appears truncated by default pagination (page 1 full or next cursor),
        # absence on page 1 does not prove authorization exclusion.
        if (
            outcome.control_ok
            and outcome.treatment_observations
            and all(o.is_2xx and not o.is_html for o in outcome.treatment_observations)
            and all(not eff.has_effect for eff in outcome.treatment_effects)
        ):
            if cell.channel == Channel.LISTING.value and _is_sibling_view_listing(target_resource):
                # ``/series/with-annotations`` next to ``/series/{id}`` is a view, not the collection: it may be
                # filtered by the caller's own activity, so an omission there is not an exclusion.
                return CellMeasurement(
                    cell=cell,
                    actor=actor_name,
                    outcome=CellOutcome.UNAVAILABLE,
                    statuses=outcome.treatment_statuses,
                    detail="LISTING_OMITTED_SIBLING_VIEW",
                )
            if any(looks_paginated_truncated(o) for o in outcome.treatment_observations):
                return CellMeasurement(
                    cell=cell,
                    actor=actor_name,
                    outcome=CellOutcome.UNAVAILABLE,
                    statuses=outcome.treatment_statuses,
                    detail="LISTING_OMITTED_PAGINATED",
                )
            narrowed = self._scope_flag_recheck(
                cell, actor_name=actor_name, outcome=outcome, target_resource=target_resource
            ) if self.scope_flags else None
            if narrowed is not None:
                return narrowed
            anchor = Anchor(
                kind="LISTING_EXCLUSION",
                source=ScopeEvidenceSource.LISTING_EXCLUSION,
                operation=op_key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail=f"Owner listing includes {target_resource.resource_id}, {actor_name} listing omits it",
            )
            return CellMeasurement(
                cell=cell,
                actor=actor_name,
                outcome=CellOutcome.WITHHELD,
                anchor=anchor,
                statuses=outcome.treatment_statuses,
                detail="LISTING_OMITTED",
            )

        return None

    def _scope_flag_recheck(
        self, cell: Cell, *, actor_name: str, outcome: Any, target_resource: Resource
    ) -> CellMeasurement | None:
        """UNAVAILABLE when the omitting listing shows the record to the tester once its scope-widening flags are set
        true (``withPartners``, ``shared``): the default listing was narrower than what the tester may see, so the
        omission is no exclusion. None when the listing has no such flag or the widened read omits it too."""
        first = outcome.treatment_observations[0]
        path = first.probe.path
        base_query = dict(first.probe.query or {})
        flags = [f for f in scope_widening_params(self.openapi, self.openapi.match_path("GET", path))
                 if f not in base_query]
        if not flags:
            return None
        widened = self.runner.run_read(
            resource=target_resource,
            tester=actor_name,
            path=path,
            query=base_query,
            repetitions=1,
            collection_mode=True,
            tag=f"cell:{cell.channel}_SCOPE_FLAGS:{cell.actor_slot.value}",
            extra_query={f: "true" for f in flags},
        )
        if not widened.reproduced_effect:
            return None
        return CellMeasurement(
            cell=cell,
            actor=actor_name,
            outcome=CellOutcome.UNAVAILABLE,
            statuses=outcome.treatment_statuses,
            detail="LISTING_OMITTED_SCOPE_FLAG",
        )


def _fill_declared_query(query: dict[str, Any], resource: Resource) -> dict[str, Any] | None:
    """A declared channel's query with per-object values (``{field:<name>}``) taken from the object's own fields;
    None when the object lacks one."""
    fields = unwrap_object(resource.body) if isinstance(resource.body, dict) else None
    out: dict[str, Any] = {}
    for key, value in query.items():
        name = field_token_name(value)
        if name is None:
            out[key] = value
            continue
        filled = (fields or {}).get(name)
        if not isinstance(filled, str) or not filled.strip():
            return None
        out[key] = filled
    return out


def _is_sibling_view_listing(resource: Resource) -> bool:
    """True when the record's listing is a word route beside its item route (``/tasks/all`` by ``/tasks/{id}``)."""
    col = (resource.collection_path or "").split("?", 1)[0].rstrip("/")
    item = (resource.item_path or "").split("?", 1)[0].rstrip("/")
    if not col or not item or "/" not in col or "/" not in item:
        return False
    col_base, word = col.rsplit("/", 1)
    return bool(word) and not word.startswith("{") and col_base == item.rsplit("/", 1)[0]
