"""Hypothesis falsification loop collecting server-refusal anchors on the 4-axis grid."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    CellOutcome,
    Channel,
    DeclaredChannel,
    LifecycleGrantPair,
    StateChange,
)
from falsifyrest.grid.hypotheses import ALLOWED_HYPOTHESES, IntentHypothesis, initial_hypotheses
from falsifyrest.grid.predictions import predict, refutes
from falsifyrest.grid.primitives import CellExecutor, CellMeasurement, resolve_actor_slots
from falsifyrest.grid.selector import build_candidate_cells, build_discovery_cells, select_next_cell
from falsifyrest.grounding.seed_pool import normalize_stem
from falsifyrest.substrate.models import Actor, Anchor, Operation, Resource, ScopeEvidenceSource

_ADMIN_ROLE_WORDS: tuple[str, ...] = ("admin", "super", "root", "host")


def _is_admin_actor(actor: Actor, server_role: str | None = None) -> bool:
    for role in (actor.role, server_role or ""):
        low = role.lower()
        if any(w in low for w in _ADMIN_ROLE_WORDS):
            return True
    return False

_OWNER_FIELD_KEYS: frozenset[str] = frozenset(
    {
        "ownerid",
        "owner_id",
        "creatorid",
        "creator_id",
        "userid",
        "user_id",
        "authorid",
        "author_id",
        "createdby",
        "created_by",
        "owner",
        "creator",
        "author",
    }
)
_SUMMARY_STUB_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "uuid",
        "_id",
        "key",
        "slug",
        "code",
        "number",
        "name",
        "title",
        "label",
        "text",
        "comment",
        "color",
        "colour",
        "country",
        "currency",
        "timezone",
        "visible",
        "active",
        "enabled",
        "archived",
        "type",
        "status",
        "parent",
        "parentid",
        "parent_id",
        "parenttitle",
        "parent_title",
        "meta",
        "metafields",
        "meta_fields",
    }
)


def _is_compact_summary_stub(
    measurement: CellMeasurement,
    detail_keys: frozenset[str],
) -> bool:
    """Return True when a LISTING item is a redacted reference/dropdown summary of a richer detail object."""
    if not measurement.matched_item_keys or len(detail_keys) < 6:
        return False
    omitted_detail_keys = detail_keys - measurement.matched_item_keys
    if len(omitted_detail_keys) < 3:
        return False
    # All non-empty string values in the listing item must be basic display/selector metadata fields.
    return measurement.matched_item_string_keys.issubset(_SUMMARY_STUB_KEYS)


@dataclass
class GridEvidence:
    """Complete evidence bundle emitted by the 4-axis grid for one authorization case."""

    case_id: str
    operation: str
    resource: Resource
    tester: str
    action: Action
    primary_outcome: CellOutcome
    primary_statuses: tuple[int, ...] = ()
    spec_requires_auth: bool | None = None
    same_tenant: bool = False
    tester_anonymous: bool = False
    owner_field_mismatch: bool = False
    allow_non_refusal_owner_field: bool = False
    alive_hypotheses: set[IntentHypothesis] = field(default_factory=set)
    refuted_hypotheses: set[IntentHypothesis] = field(default_factory=set)
    measurements: list[CellMeasurement] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)
    evidence_tags: list[str] = field(default_factory=list)
    query: dict[str, Any] = field(default_factory=dict)
    detail: str = ""


@dataclass(frozen=True)
class _CachedScopeResolution:
    alive: frozenset[IntentHypothesis]
    refuted: frozenset[IntentHypothesis]
    anchors: tuple[Anchor, ...]
    measurements: tuple[CellMeasurement, ...]


class GridResolver:
    """Drives hypothesis falsification and cross-channel discovery over the 4-axis grid."""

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
        self._scope_cache: dict[tuple[str, str, str, str, bool | None], _CachedScopeResolution] = {}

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
            if key.lower() in _OWNER_FIELD_KEYS and _matches_owner_only(val):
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
    ) -> _CachedScopeResolution:
        action_kind = "READ" if action == Action.READ else "MUTATE"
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
        alive = initial_hypotheses(owner_actor, tester_actor, spec_requires_auth=spec_requires_auth)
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

        resolved = _CachedScopeResolution(
            alive=frozenset(alive),
            refuted=frozenset(refuted),
            anchors=tuple(anchors),
            measurements=tuple(measurements),
        )
        self._scope_cache[cache_key] = resolved
        return resolved

    def resolve_case(
        self,
        *,
        resource: Resource,
        tester_name: str,
        action: Action = Action.READ,
        spec_requires_auth: bool | None = None,
        declared_channels: list[DeclaredChannel] | None = None,
        write_changes: dict[str, Any] | None = None,
        write_method: str | None = None,
        case_suffix: str = "",
    ) -> list[GridEvidence]:
        """Evaluate ``(resource, tester, action)`` on the 4-axis grid.

        Returns one primary ``GridEvidence`` plus any P2 cross-channel leak findings
        discovered when ``BY_ID`` was refused.
        """
        owner_actor = self.actors[resource.owner]
        tester_actor = self.actors[tester_name]
        same_tenant = (
            owner_actor.tenant is not None
            and tester_actor.tenant is not None
            and owner_actor.tenant == tester_actor.tenant
        )
        method_label = write_method.upper() if (action == Action.WRITE and write_method) else {
            "READ": "GET",
            "WRITE": "PATCH",
            "DELETE": "DELETE",
        }[action.value]
        op_key = f"{method_label} {resource.operation_path}"
        suffix = f":{case_suffix}" if case_suffix else ""
        case_id = f"grid:{op_key}:{resource.resource_id}:{tester_name}{suffix}"

        # 1. Measure the primary cell: (TESTER, BY_ID, DEFAULT, action)
        primary_cell = Cell(
            actor_slot=ActorSlot.TESTER,
            channel=Channel.BY_ID.value,
            state=StateChange.DEFAULT,
            action=action,
        )
        primary_m = self.executor.execute(
            primary_cell,
            resource=resource,
            actor_name=tester_name,
            write_changes=write_changes,
            write_method=write_method,
        )

        evidence = GridEvidence(
            case_id=case_id,
            operation=op_key,
            resource=resource,
            tester=tester_name,
            action=action,
            primary_outcome=primary_m.outcome,
            primary_statuses=primary_m.statuses,
            spec_requires_auth=spec_requires_auth,
            same_tenant=same_tenant,
            tester_anonymous=tester_actor.anonymous,
            measurements=[primary_m],
            evidence_tags=list(primary_m.evidence_tags),
            query=dict(primary_m.query),
            detail=primary_m.detail,
        )

        # Branch A: Primary check failed/unavailable -> cannot adjudicate violation
        if primary_m.outcome == CellOutcome.UNAVAILABLE:
            return [evidence]

        # Branch B: Server DENIED primary BY_ID -> SUPPORTED on BY_ID, AND run P2 cross-channel discovery (READ)!
        if primary_m.outcome == CellOutcome.WITHHELD:
            if primary_m.anchor is not None:
                evidence.anchors.append(primary_m.anchor)
            results = [evidence]
            is_primary_item_op = resource.operation_path.rstrip("/").endswith("}")
            if action == Action.READ and is_primary_item_op and primary_m.anchor is not None and not tester_actor.anonymous:
                detail_keys = primary_m.control_keys
                if not detail_keys and isinstance(resource.body, dict):
                    detail_keys = frozenset(str(k).lower() for k in resource.body)
                results.extend(
                    self._discover_cross_channel_leaks(
                        resource=resource,
                        tester_name=tester_name,
                        refusal_anchor=primary_m.anchor,
                        same_tenant=same_tenant,
                        declared_channels=declared_channels,
                        detail_keys=detail_keys,
                    )
                )
            return results

        # Branch C: Primary check SUCCEEDED (SHOWN) -> run or reuse hypothesis falsification!
        if tester_actor.anonymous:
            alive = initial_hypotheses(owner_actor, tester_actor, spec_requires_auth=spec_requires_auth)
            if spec_requires_auth is True:
                evidence.anchors.append(
                    Anchor(
                        kind="SPEC_AUTHENTICATION",
                        source=None,
                        operation=op_key,
                        actor=tester_name,
                        statuses=primary_m.statuses,
                        detail="Anonymous access succeeded on OpenAPI auth-required operation",
                    )
                )
            elif action in (Action.WRITE, Action.DELETE) and (resource.collection_path or resource.parent_path):
                # For anonymous mutations on specs that omit security, check if anonymous is denied/excluded on LISTING.
                anon_list_cell = Cell(
                    actor_slot=ActorSlot.ANONYMOUS,
                    channel=Channel.LISTING.value,
                    state=StateChange.DEFAULT,
                    action=Action.READ,
                )
                m_anon_list = self.executor.execute(anon_list_cell, resource=resource, actor_name=tester_name)
                evidence.measurements.append(m_anon_list)
                if m_anon_list.anchor is not None:
                    evidence.anchors.append(m_anon_list.anchor)
            elif action == Action.READ and resource.parent_path:
                # For embedded child READ with omitted spec security, check if server refuses anonymous on parent collection.
                anon_list_cell = Cell(
                    actor_slot=ActorSlot.ANONYMOUS,
                    channel=Channel.LISTING.value,
                    state=StateChange.DEFAULT,
                    action=Action.READ,
                )
                m_anon_list = self.executor.execute(anon_list_cell, resource=resource, actor_name=tester_name)
                evidence.measurements.append(m_anon_list)
                if m_anon_list.anchor is not None and m_anon_list.anchor.source == ScopeEvidenceSource.SERVER_REFUSAL:
                    evidence.anchors.append(
                        Anchor(
                            kind="SERVER_REFUSAL",
                            source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                            operation=m_anon_list.anchor.operation,
                            actor=tester_name,
                            statuses=m_anon_list.anchor.statuses,
                            detail=f"Anonymous refused on parent collection {m_anon_list.anchor.operation} but read child via {op_key}",
                        )
                    )
            evidence.alive_hypotheses = alive
            evidence.refuted_hypotheses = set()
            return [evidence]

        scope = self._resolve_scope(
            resource=resource,
            owner_actor=owner_actor,
            tester_actor=tester_actor,
            action=action,
            spec_requires_auth=spec_requires_auth,
            declared_channels=declared_channels,
            primary_cell=primary_cell,
            write_changes=write_changes,
            write_method=write_method,
        )
        evidence.measurements.extend(scope.measurements)
        evidence.alive_hypotheses = set(scope.alive)
        evidence.refuted_hypotheses = set(scope.refuted)
        evidence.anchors = list(scope.anchors)

        # Privilege-direction guard: within the same instance (not cross-tenant), a strictly
        # higher-privileged ADMIN accessing a non-admin owner's resource is expected administrative
        # entitlement (ROLE_ENTITLED) unless the server explicitly refused the ADMIN actor itself.
        diff_tenant = (
            owner_actor.tenant is not None
            and tester_actor.tenant is not None
            and owner_actor.tenant != tester_actor.tenant
        )
        tester_ident = self.executor.identity.verify(tester_name)
        owner_ident = self.executor.identity.verify(resource.owner)
        tester_is_admin = _is_admin_actor(tester_actor, tester_ident.server_role if tester_ident else None)
        owner_is_admin = _is_admin_actor(owner_actor, owner_ident.server_role if owner_ident else None)
        tester_directly_refused = any(
            a.source == ScopeEvidenceSource.SERVER_REFUSAL and a.actor == tester_name
            for a in evidence.anchors
        )
        if not diff_tenant and tester_is_admin and not owner_is_admin and not tester_directly_refused:
            evidence.alive_hypotheses.add(IntentHypothesis.ROLE_ENTITLED)
            evidence.refuted_hypotheses.discard(IntentHypothesis.ROLE_ENTITLED)
            return [evidence]

        self._attach_owner_field_evidence(
            evidence,
            resource=resource,
            tester_name=tester_name,
            op_key=op_key,
            primary_statuses=primary_m.statuses,
        )
        results = [evidence]
        if action == Action.READ:
            of_leak = self._discover_owner_filter_leak(
                resource=resource,
                tester_name=tester_name,
                same_tenant=same_tenant,
                scope=scope,
                declared_channels=declared_channels,
            )
            if of_leak is not None:
                results.append(of_leak)
        return results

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
        scope: _CachedScopeResolution,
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

    def resolve_post_action_case(
        self,
        *,
        resource: Resource,
        tester_name: str,
        action_op: Operation,
        spec_requires_auth: bool | None = None,
        declared_channels: list[DeclaredChannel] | None = None,
    ) -> GridEvidence:
        """Evaluate a POST sub-action on a resource (e.g. ``POST /api/items/{id}/archive``)."""
        owner_actor = self.actors[resource.owner]
        tester_actor = self.actors[tester_name]
        same_tenant = (
            owner_actor.tenant is not None
            and tester_actor.tenant is not None
            and owner_actor.tenant == tester_actor.tenant
        )
        primary_m = self.executor.execute_post_action(
            resource=resource,
            actor_name=tester_name,
            action_op=action_op,
        )
        evidence = GridEvidence(
            case_id=f"grid:{action_op.key}:{resource.resource_id}:{tester_name}",
            operation=action_op.key,
            resource=resource,
            tester=tester_name,
            action=Action.WRITE,
            primary_outcome=primary_m.outcome,
            primary_statuses=primary_m.statuses,
            spec_requires_auth=spec_requires_auth,
            same_tenant=same_tenant,
            tester_anonymous=tester_actor.anonymous,
            measurements=[primary_m],
            evidence_tags=list(primary_m.evidence_tags),
            detail=primary_m.detail,
        )
        if primary_m.outcome != CellOutcome.SHOWN:
            if primary_m.anchor is not None:
                evidence.anchors.append(primary_m.anchor)
            return evidence

        scope = self._resolve_scope(
            resource=resource,
            owner_actor=owner_actor,
            tester_actor=tester_actor,
            action=Action.WRITE,
            spec_requires_auth=spec_requires_auth,
            declared_channels=declared_channels,
            primary_cell=primary_m.cell,
        )
        evidence.measurements.extend(scope.measurements)
        evidence.alive_hypotheses = set(scope.alive)
        evidence.refuted_hypotheses = set(scope.refuted)
        evidence.anchors = list(scope.anchors)
        self._attach_owner_field_evidence(
            evidence,
            resource=resource,
            tester_name=tester_name,
            op_key=action_op.key,
            primary_statuses=primary_m.statuses,
        )
        return evidence

    def resolve_association_case(
        self,
        *,
        parent_resource: Resource,
        tester_name: str,
        assoc_op: Operation,
        assoc_path: str,
        fallback_paths: tuple[str, ...] = (),
        spec_requires_auth: bool | None = None,
        declared_channels: list[DeclaredChannel] | None = None,
    ) -> GridEvidence:
        """Evaluate a 2-param association POST/DELETE route (e.g. ``POST /api/parent/{id}/rel/{childId}``)."""
        owner_actor = self.actors[parent_resource.owner]
        tester_actor = self.actors[tester_name]
        same_tenant = (
            owner_actor.tenant is not None
            and tester_actor.tenant is not None
            and owner_actor.tenant == tester_actor.tenant
        )
        act = Action.DELETE if assoc_op.method.upper() == "DELETE" else Action.WRITE
        primary_m = self.executor.execute_association(
            parent_resource=parent_resource,
            actor_name=tester_name,
            assoc_op=assoc_op,
            assoc_path=assoc_path,
            fallback_paths=fallback_paths,
        )
        evidence = GridEvidence(
            case_id=f"grid:{assoc_op.key}:{parent_resource.resource_id}:{tester_name}",
            operation=assoc_op.key,
            resource=parent_resource,
            tester=tester_name,
            action=act,
            primary_outcome=primary_m.outcome,
            primary_statuses=primary_m.statuses,
            spec_requires_auth=spec_requires_auth,
            same_tenant=same_tenant,
            tester_anonymous=tester_actor.anonymous,
            measurements=[primary_m],
            evidence_tags=list(primary_m.evidence_tags),
            detail=primary_m.detail,
        )
        if primary_m.outcome != CellOutcome.SHOWN:
            if primary_m.anchor is not None:
                evidence.anchors.append(primary_m.anchor)
            return evidence

        scope = self._resolve_scope(
            resource=parent_resource,
            owner_actor=owner_actor,
            tester_actor=tester_actor,
            action=act,
            spec_requires_auth=spec_requires_auth,
            declared_channels=declared_channels,
            primary_cell=primary_m.cell,
        )
        evidence.measurements.extend(scope.measurements)
        evidence.alive_hypotheses = set(scope.alive)
        evidence.refuted_hypotheses = set(scope.refuted)
        evidence.anchors = list(scope.anchors)
        # Also check parent BY_ID read denial as an explicit refusal anchor if scope lacked one
        if not evidence.anchors:
            by_id_cell = Cell(
                actor_slot=ActorSlot.TESTER,
                channel=Channel.BY_ID.value,
                state=StateChange.DEFAULT,
                action=Action.READ,
            )
            m_read = self.executor.execute(by_id_cell, resource=parent_resource, actor_name=tester_name)
            evidence.measurements.append(m_read)
            if m_read.anchor is not None:
                evidence.anchors.append(m_read.anchor)
                evidence.alive_hypotheses -= ALLOWED_HYPOTHESES
                evidence.refuted_hypotheses |= ALLOWED_HYPOTHESES
        self._attach_owner_field_evidence(
            evidence,
            resource=parent_resource,
            tester_name=tester_name,
            op_key=assoc_op.key,
            primary_statuses=primary_m.statuses,
        )
        return evidence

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
            if cell.channel == Channel.LISTING.value and _is_compact_summary_stub(m, detail_keys):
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

    def resolve_lifecycle_case(
        self,
        *,
        resource: Resource,
        tester_name: str,
        pair: LifecycleGrantPair,
    ) -> GridEvidence:
        """C4 Lifecycle cell: verify whether access persists after membership revocation."""
        owner_actor = self.actors[resource.owner]
        tester_actor = self.actors[tester_name]
        same_tenant = (
            owner_actor.tenant is not None
            and tester_actor.tenant is not None
            and owner_actor.tenant == tester_actor.tenant
        )
        cell = Cell(
            actor_slot=ActorSlot.TESTER,
            channel=Channel.BY_ID.value,
            state=StateChange.MEMBERSHIP_REVOKED,
            action=Action.READ,
        )
        m = self.executor.execute(cell, resource=resource, actor_name=tester_name, lifecycle_pair=pair)
        op_key = f"GET {resource.operation_path}"
        return GridEvidence(
            case_id=f"grid:lifecycle:{resource.operation_path}:{resource.resource_id}:{tester_name}",
            operation=op_key,
            resource=resource,
            tester=tester_name,
            action=Action.READ,
            primary_outcome=m.outcome,
            primary_statuses=m.statuses,
            same_tenant=same_tenant,
            alive_hypotheses={IntentHypothesis.OWNER_PRIVATE} if m.outcome == CellOutcome.SHOWN else set(),
            refuted_hypotheses=set(ALLOWED_HYPOTHESES) if m.outcome == CellOutcome.SHOWN else set(),
            measurements=[m],
            anchors=[m.anchor] if m.anchor is not None else [],
            detail=m.detail,
        )
