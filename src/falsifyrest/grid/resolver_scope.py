"""Scope resolution of one case and discovery of leaks through owner filters and other channels."""
from __future__ import annotations

from typing import Any

from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    CellOutcome,
    Channel,
    DeclaredChannel,
    StateChange,
)
from falsifyrest.grid.hypotheses import ALLOWED_HYPOTHESES, IntentHypothesis, initial_hypotheses
from falsifyrest.grid.predictions import predict, refutes
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.primitives_support import CellMeasurement, resolve_actor_slots
from falsifyrest.grid.resolver_support import (
    CachedScopeResolution,
    GridEvidence,
    is_compact_summary_stub,
)
from falsifyrest.grid.selector import build_candidate_cells, build_discovery_cells, select_next_cell
from falsifyrest.grounding.seed_pool import normalize_stem
from falsifyrest.priors.vocabulary import OWNER_FIELD_KEYS
from falsifyrest.substrate.models import Actor, Anchor, Resource, ScopeEvidenceSource


class ScopeResolver:
    """Scope resolution of one case and discovery of leaks through owner filters and other channels."""

    def __init__(
        self,
        *,
        executor: CellExecutor,
        actors: dict[str, Actor],
        max_cells_per_case: int = 12,
        enable_state_axis: bool = True,
        allow_non_refusal_owner_field: bool = False,
    ) -> None:
        self.executor = executor
        self.actors = actors
        self.max_cells_per_case = max_cells_per_case
        self.enable_state_axis = enable_state_axis
        self.allow_non_refusal_owner_field = allow_non_refusal_owner_field
        # Reuse already-measured scope/refusal cells across identical (resource, tester, action-kind, auth-spec).
        self._scope_cache: dict[tuple[str, str, str, str, bool | None], CachedScopeResolution] = {}

    def _detect_owner_field_mismatch(self, resource: Resource, tester_name: str) -> bool:
        """Return True iff ``resource.body`` explicitly binds an owner field to ``resource.owner`` and not ``tester_name``."""
        if not isinstance(resource.body, dict):
            return False
        owner_id = self.executor.identity.verify(resource.owner)
        tester_id = self.executor.identity.verify(tester_name)
        if owner_id is None or tester_id is None:
            return False
        owner_vals = {v for v in ({owner_id.principal} | set(owner_id.unique_values)) if v}
        tester_vals = {v for v in ({tester_id.principal} | set(tester_id.unique_values)) if v}

        def _matches_owner_only(raw_val: Any) -> bool:
            if isinstance(raw_val, bool) or raw_val is None:
                return False
            if isinstance(raw_val, (str, int)):
                s = str(raw_val).strip()
                return bool(s) and s in owner_vals and s not in tester_vals
            if isinstance(raw_val, dict):
                for sub_k in ("id", "userId", "user_id", "username", "email", "sub"):
                    if sub_k in raw_val and _matches_owner_only(raw_val[sub_k]):
                        return True
            return False

        for key, val in resource.body.items():
            if key.lower() in OWNER_FIELD_KEYS and _matches_owner_only(val):
                return True
        return False

    def _operation_for_channel(
        self,
        *,
        channel: str,
        resource: Resource,
        declared_map: dict[str, DeclaredChannel],
    ) -> str:
        """Resolve the OpenAPI operation key corresponding to a read channel."""
        raw_path: str | None = None
        if channel in (Channel.LISTING.value, Channel.OWNER_FILTER.value):
            raw_path = resource.collection_path
        elif channel in (Channel.PARENT_EMBED.value, Channel.INCLUDE.value):
            raw_path = resource.parent_path
        elif channel in declared_map:
            raw_path = declared_map[channel].path_template
        target = raw_path or resource.collection_path or resource.parent_path or resource.operation_path
        matched = self.executor.openapi.match_path("GET", target)
        return matched.key if matched is not None else f"GET {target}"

    def _resolve_scope(
        self,
        *,
        resource: Resource,
        owner_actor: Actor,
        tester_actor: Actor,
        action: Action,
        spec_requires_auth: bool | None,
        declared_channels: list[DeclaredChannel] | None,
        primary_cell: Cell,
        write_changes: dict[str, Any] | None = None,
        write_method: str | None = None,
    ) -> CachedScopeResolution:
        action_kind = action.value
        cache_key = (resource.operation_path, resource.resource_id, tester_actor.name, action_kind, spec_requires_auth)
        cached = self._scope_cache.get(cache_key)
        if cached is not None:
            return cached

        declared_map = {d.name: d for d in (declared_channels or [])}
        slots = resolve_actor_slots(owner=owner_actor, tester=tester_actor, actors=self.actors)
        same_tenant = (
            owner_actor.tenant is not None
            and tester_actor.tenant is not None
            and owner_actor.tenant == tester_actor.tenant
        )
        alive = initial_hypotheses(owner_actor, tester_actor, spec_requires_auth=spec_requires_auth, action=action)
        refuted: set[IntentHypothesis] = set()
        candidates = build_candidate_cells(
            resource=resource,
            available_slots=set(slots.keys()),
            action=action,
            declared_channels=declared_channels,
            enable_state_axis=self.enable_state_axis,
            exclude_by_id_tester=True,
        )
        measured_cells: set[Cell] = {primary_cell}
        measurements: list[CellMeasurement] = []
        anchors: list[Anchor] = []

        for _ in range(self.max_cells_per_case):
            allowed_alive = alive & ALLOWED_HYPOTHESES
            if not allowed_alive and anchors:
                break

            next_cell = select_next_cell(
                candidates,
                alive,
                measured_cells,
                spec_requires_auth=spec_requires_auth,
            )
            if next_cell is None:
                break

            measured_cells.add(next_cell)
            concrete_actor = slots.get(next_cell.actor_slot)
            if not concrete_actor:
                continue

            m = self.executor.execute(
                next_cell,
                resource=resource,
                actor_name=concrete_actor,
                declared_channels=declared_map,
                write_changes=write_changes if next_cell.action == Action.WRITE else None,
                write_method=write_method if next_cell.action == Action.WRITE else None,
            )
            measurements.append(m)
            if m.anchor is not None:
                anchors.append(m.anchor)

            for hyp in list(alive):
                expected = predict(next_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        # Fallback anchor check: if tester's LISTING cell wasn't chosen and we still have no anchor,
        # measure (TESTER, LISTING) directly because listing exclusion is a primary scope anchor.
        listing_cell = Cell(
            actor_slot=ActorSlot.TESTER,
            channel=Channel.LISTING.value,
            state=StateChange.DEFAULT,
            action=Action.READ,
        )
        if not anchors and (resource.collection_path or resource.parent_path) and listing_cell not in measured_cells:
            measured_cells.add(listing_cell)
            m_list = self.executor.execute(listing_cell, resource=resource, actor_name=tester_actor.name)
            measurements.append(m_list)
            if m_list.anchor is not None:
                anchors.append(m_list.anchor)
            for hyp in list(alive):
                expected = predict(listing_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m_list.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        # Fallback PARENT_EMBED anchor check for nested/embedded child resources when LISTING gave no anchor.
        parent_cell = Cell(
            actor_slot=ActorSlot.TESTER,
            channel=Channel.PARENT_EMBED.value,
            state=StateChange.DEFAULT,
            action=Action.READ,
        )
        if not anchors and resource.parent_path and parent_cell not in measured_cells:
            measured_cells.add(parent_cell)
            m_parent = self.executor.execute(parent_cell, resource=resource, actor_name=tester_actor.name)
            measurements.append(m_parent)
            if m_parent.anchor is not None:
                anchors.append(m_parent.anchor)
            for hyp in list(alive):
                expected = predict(parent_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m_parent.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        # Fallback LOWER_ROLE refusal anchor for cross-tenant WRITE/DELETE when same-tenant low-role is denied.
        low_cell = Cell(
            actor_slot=ActorSlot.LOWER_ROLE,
            channel=Channel.BY_ID.value,
            state=StateChange.DEFAULT,
            action=action,
        )
        if (
            not anchors
            and owner_actor.tenant is not None
            and not same_tenant
            and action in (Action.WRITE, Action.DELETE)
            and ActorSlot.LOWER_ROLE in slots
            and low_cell not in measured_cells
        ):
            measured_cells.add(low_cell)
            m_low = self.executor.execute(
                low_cell,
                resource=resource,
                actor_name=slots[ActorSlot.LOWER_ROLE],
                write_changes=write_changes if action == Action.WRITE else None,
                write_method=write_method if action == Action.WRITE else None,
            )
            measurements.append(m_low)
            if m_low.anchor is not None:
                anchors.append(m_low.anchor)
                # Server refuses same-tenant lower-role mutation -> resource is NOT public or field-open to outsiders.
                for hyp in (IntentHypothesis.PUBLIC, IntentHypothesis.FIELD_PRIVATE):
                    if hyp in alive:
                        alive.remove(hyp)
                        refuted.add(hyp)

        # Fallback PUBLIC check: if PUBLIC is still alive on a non-auth-required endpoint and
        # (ANONYMOUS, BY_ID) was not measured yet, probe it directly so PUBLIC is decided cleanly.
        anon_cell = Cell(
            actor_slot=ActorSlot.ANONYMOUS,
            channel=Channel.BY_ID.value,
            state=StateChange.DEFAULT,
            action=Action.READ,
        )
        if (
            IntentHypothesis.PUBLIC in alive
            and spec_requires_auth is not True
            and ActorSlot.ANONYMOUS in slots
            and anon_cell not in measured_cells
        ):
            measured_cells.add(anon_cell)
            m_anon = self.executor.execute(anon_cell, resource=resource, actor_name=slots[ActorSlot.ANONYMOUS])
            measurements.append(m_anon)
            if m_anon.anchor is not None:
                anchors.append(m_anon.anchor)
            for hyp in list(alive):
                expected = predict(anon_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m_anon.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        # If PUBLIC is still alive after (ANONYMOUS, BY_ID) returned UNAVAILABLE (e.g. 500 on missing JWT),
        # probe (ANONYMOUS, LISTING) on the resource or enclosing ancestor collection to decide PUBLIC cleanly.
        anon_list_cell = Cell(
            actor_slot=ActorSlot.ANONYMOUS,
            channel=Channel.LISTING.value,
            state=StateChange.DEFAULT,
            action=Action.READ,
        )
        anon_by_id_shown = any(
            m.cell == anon_cell and m.outcome == CellOutcome.SHOWN for m in measurements
        )
        if (
            IntentHypothesis.PUBLIC in alive
            and not anon_by_id_shown
            and spec_requires_auth is not True
            and ActorSlot.ANONYMOUS in slots
            and (resource.collection_path or resource.parent_path)
            and anon_list_cell not in measured_cells
        ):
            measured_cells.add(anon_list_cell)
            m_anon_list = self.executor.execute(anon_list_cell, resource=resource, actor_name=slots[ActorSlot.ANONYMOUS])
            measurements.append(m_anon_list)
            if m_anon_list.anchor is not None:
                anchors.append(m_anon_list.anchor)
            for hyp in list(alive):
                expected = predict(anon_list_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m_anon_list.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        resolved = CachedScopeResolution(
            alive=frozenset(alive),
            refuted=frozenset(refuted),
            anchors=tuple(anchors),
            measurements=tuple(measurements),
        )
        self._scope_cache[cache_key] = resolved
        return resolved

    def _attach_owner_field_evidence(
        self,
        evidence: GridEvidence,
        *,
        resource: Resource,
        tester_name: str,
        op_key: str,
        primary_statuses: tuple[int, ...],
    ) -> None:
        mismatch = self._detect_owner_field_mismatch(resource, tester_name)
        evidence.owner_field_mismatch = mismatch
        evidence.allow_non_refusal_owner_field = self.allow_non_refusal_owner_field
        if not mismatch or not self.allow_non_refusal_owner_field:
            return
        # On a single-instance READ (not cross-tenant), if the server deliberately included this
        # resource in tester's own LISTING, a creator/owner field reflects shared authorship, not a leak.
        owner_actor = self.actors.get(resource.owner)
        tester_actor = self.actors.get(tester_name)
        single_instance = (
            owner_actor is not None
            and tester_actor is not None
            and owner_actor.tenant is None
            and tester_actor.tenant is None
        )
        shown_in_listing = any(
            m.cell.channel == Channel.LISTING.value
            and m.cell.actor_slot == ActorSlot.TESTER
            and m.outcome == CellOutcome.SHOWN
            for m in evidence.measurements
        )
        if evidence.action == Action.READ and single_instance and shown_in_listing:
            return
        has_refusal_proof = bool(evidence.anchors) and not (evidence.alive_hypotheses & ALLOWED_HYPOTHESES)
        if not has_refusal_proof:
            evidence.anchors.append(
                Anchor(
                    kind="OWNER_FIELD",
                    source=ScopeEvidenceSource.OWNER_FIELD_MISMATCH,
                    operation=op_key,
                    actor=tester_name,
                    statuses=primary_statuses,
                    detail=f"Resource body owner field matches {resource.owner!r}, not {tester_name!r}",
                )
            )

    def _discover_owner_filter_leak(
        self,
        *,
        resource: Resource,
        tester_name: str,
        same_tenant: bool,
        scope: CachedScopeResolution,
        declared_channels: list[DeclaredChannel] | None,
    ) -> GridEvidence | None:
        """If unfiltered LISTING excluded ``tester_name``, check whether ``OWNER_FILTER`` leaks the object."""
        if not resource.collection_path:
            return None
        # Do not flag a resource that is observably PUBLIC to anonymous callers as a private filter leak.
        anon_shown = any(
            m.cell.actor_slot == ActorSlot.ANONYMOUS and m.outcome == CellOutcome.SHOWN
            for m in scope.measurements
        )
        if anon_shown or IntentHypothesis.PUBLIC in scope.alive:
            return None
        listing_anchor = next(
            (a for a in scope.anchors if a.source == ScopeEvidenceSource.LISTING_EXCLUSION),
            None,
        )
        if listing_anchor is None:
            return None
        owner_filter_cell = Cell(
            actor_slot=ActorSlot.TESTER,
            channel=Channel.OWNER_FILTER.value,
            state=StateChange.DEFAULT,
            action=Action.READ,
        )
        existing = next((m for m in scope.measurements if m.cell == owner_filter_cell), None)
        owner_filter_m = existing or self.executor.execute(
            owner_filter_cell,
            resource=resource,
            actor_name=tester_name,
        )
        if owner_filter_m.outcome != CellOutcome.SHOWN:
            return None
        if self._open_to_anonymous(owner_filter_cell, resource):
            return None
        declared_map = {d.name: d for d in (declared_channels or [])}
        op_key = self._operation_for_channel(
            channel=Channel.OWNER_FILTER.value,
            resource=resource,
            declared_map=declared_map,
        )
        cross_anchor = Anchor(
            kind="LISTING_EXCLUSION",
            source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
            operation=listing_anchor.operation,
            actor=tester_name,
            statuses=listing_anchor.statuses,
            detail=f"Excluded from {listing_anchor.operation} listing but shown via OWNER_FILTER ({owner_filter_m.query})",
        )
        return GridEvidence(
            case_id=f"grid:discovery:{Channel.OWNER_FILTER.value}:{resource.resource_id}:{tester_name}",
            operation=op_key,
            resource=resource,
            tester=tester_name,
            action=Action.READ,
            primary_outcome=CellOutcome.SHOWN,
            primary_statuses=owner_filter_m.statuses,
            same_tenant=same_tenant,
            alive_hypotheses={IntentHypothesis.OWNER_PRIVATE},
            refuted_hypotheses=set(ALLOWED_HYPOTHESES),
            measurements=[owner_filter_m],
            anchors=[cross_anchor],
            query=dict(owner_filter_m.query),
            detail="CROSS_CHANNEL_LEAK_VIA_OWNER_FILTER",
        )

    def _open_to_anonymous(self, cell: Cell, resource: Resource) -> bool:
        """The same query answered for an anonymous caller: the route is open by design, so the object showing
        through it is not a leak past the owner's listing."""
        if "anonymous" not in self.actors:
            return False
        anonymous = Cell(actor_slot=ActorSlot.ANONYMOUS, channel=cell.channel, state=cell.state, action=cell.action)
        measured = self.executor.execute(anonymous, resource=resource, actor_name="anonymous")
        return measured.outcome == CellOutcome.SHOWN

    def _discover_cross_channel_leaks(
        self,
        *,
        resource: Resource,
        tester_name: str,
        refusal_anchor: Anchor,
        same_tenant: bool,
        declared_channels: list[DeclaredChannel] | None,
        detail_keys: frozenset[str] = frozenset(),
    ) -> list[GridEvidence]:
        """P2 Grid Discovery: BY_ID was refused -> probe other channels for the same object."""
        declared_map = {d.name: d for d in (declared_channels or [])}
        res_stem = normalize_stem(resource.collection_path or resource.operation_path)
        leaks: list[GridEvidence] = []
        for cell in build_discovery_cells(resource=resource, declared_channels=declared_channels):
            if cell.channel in declared_map and resource.resource_id.isdigit():
                decl_stem = normalize_stem(declared_map[cell.channel].path_template)
                if res_stem and decl_stem and decl_stem != res_stem:
                    continue
            m = self.executor.execute(
                cell,
                resource=resource,
                actor_name=tester_name,
                declared_channels=declared_map,
            )
            if m.outcome != CellOutcome.SHOWN:
                continue
            if cell.channel == Channel.LISTING.value and is_compact_summary_stub(m, detail_keys):
                continue
            cross_anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                operation=refusal_anchor.operation,
                actor=tester_name,
                statuses=refusal_anchor.statuses,
                detail=f"Refused on {refusal_anchor.operation} but shown via {cell.channel}",
            )
            op_key = self._operation_for_channel(
                channel=cell.channel,
                resource=resource,
                declared_map=declared_map,
            )
            leaks.append(
                GridEvidence(
                    case_id=f"grid:discovery:{cell.channel}:{resource.resource_id}:{tester_name}",
                    operation=op_key,
                    resource=resource,
                    tester=tester_name,
                    action=Action.READ,
                    primary_outcome=CellOutcome.SHOWN,
                    primary_statuses=m.statuses,
                    same_tenant=same_tenant,
                    alive_hypotheses={IntentHypothesis.OWNER_PRIVATE},
                    refuted_hypotheses=set(ALLOWED_HYPOTHESES),
                    measurements=[m],
                    anchors=[cross_anchor],
                    query=dict(m.query),
                    detail=f"CROSS_CHANNEL_LEAK_VIA_{cell.channel}",
                )
            )
        return leaks
