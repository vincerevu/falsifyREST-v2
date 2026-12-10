"""Hypothesis falsification loop collecting server-refusal anchors on the 4-axis grid."""
from __future__ import annotations

from dataclasses import dataclass, field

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
from falsifyrest.substrate.models import Actor, Anchor, Resource, ScopeEvidenceSource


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
    alive_hypotheses: set[IntentHypothesis] = field(default_factory=set)
    refuted_hypotheses: set[IntentHypothesis] = field(default_factory=set)
    measurements: list[CellMeasurement] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)
    detail: str = ""


class GridResolver:
    """Drives hypothesis falsification and cross-channel discovery over the 4-axis grid."""

    def __init__(
        self,
        *,
        executor: CellExecutor,
        actors: dict[str, Actor],
        max_cells_per_case: int = 12,
        enable_state_axis: bool = True,
    ) -> None:
        self.executor = executor
        self.actors = actors
        self.max_cells_per_case = max_cells_per_case
        self.enable_state_axis = enable_state_axis

    def resolve_case(
        self,
        *,
        resource: Resource,
        tester_name: str,
        action: Action = Action.READ,
        spec_requires_auth: bool | None = None,
        declared_channels: list[DeclaredChannel] | None = None,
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
        method_label = {"READ": "GET", "WRITE": "PATCH", "DELETE": "DELETE"}[action.value]
        op_key = f"{method_label} {resource.operation_path}"
        case_id = f"grid:{op_key}:{resource.resource_id}:{tester_name}"

        declared_map = {d.name: d for d in (declared_channels or [])}
        slots = resolve_actor_slots(owner=owner_actor, tester=tester_actor, actors=self.actors)

        # 1. Measure the primary cell: (TESTER, BY_ID, DEFAULT, action)
        primary_cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=action)
        primary_m = self.executor.execute(primary_cell, resource=resource, actor_name=tester_name)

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
            if action == Action.READ and primary_m.anchor is not None and not tester_actor.anonymous:
                results.extend(
                    self._discover_cross_channel_leaks(
                        resource=resource,
                        tester_name=tester_name,
                        refusal_anchor=primary_m.anchor,
                        same_tenant=same_tenant,
                        declared_channels=declared_channels,
                    )
                )
            return results

        # Branch C: Primary check SUCCEEDED (SHOWN) -> run hypothesis falsification loop!
        alive = initial_hypotheses(owner_actor, tester_actor, spec_requires_auth=spec_requires_auth)
        refuted: set[IntentHypothesis] = set()

        # Anonymous access when OpenAPI explicitly declares requires_auth=True -> SPEC_AUTHENTICATION anchor!
        if tester_actor.anonymous and spec_requires_auth is True:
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
            evidence.alive_hypotheses = alive
            evidence.refuted_hypotheses = refuted
            return [evidence]

        # Anonymous access when OpenAPI explicitly allows anonymous -> REFUTED immediately
        if tester_actor.anonymous and spec_requires_auth is False:
            evidence.alive_hypotheses = alive
            evidence.refuted_hypotheses = refuted
            return [evidence]

        candidates = build_candidate_cells(
            resource=resource,
            available_slots=set(slots.keys()),
            action=action,
            declared_channels=declared_channels,
            enable_state_axis=self.enable_state_axis,
            exclude_by_id_tester=True,
        )
        measured_cells: set[Cell] = {primary_cell}
        anchors: list[Anchor] = []

        for _ in range(self.max_cells_per_case):
            # Stop early when every allowed hypothesis is refuted AND we already have a server anchor.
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
            )
            evidence.measurements.append(m)
            if m.anchor is not None:
                anchors.append(m.anchor)

            for hyp in list(alive):
                expected = predict(next_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        # Fallback anchor check: if tester's LISTING cell wasn't chosen (e.g. hypotheses already narrow)
        # and we still have no anchor, explicitly check (TESTER, LISTING) because listing exclusion
        # is a direct server-side scope anchor.
        listing_cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.LISTING.value, state=StateChange.DEFAULT, action=Action.READ)
        if not anchors and resource.collection_path and listing_cell not in measured_cells:
            m_list = self.executor.execute(listing_cell, resource=resource, actor_name=tester_name)
            evidence.measurements.append(m_list)
            if m_list.anchor is not None:
                anchors.append(m_list.anchor)
            for hyp in list(alive):
                expected = predict(listing_cell, hyp, spec_requires_auth=spec_requires_auth)
                if refutes(expected, m_list.outcome):
                    alive.remove(hyp)
                    refuted.add(hyp)

        evidence.alive_hypotheses = alive
        evidence.refuted_hypotheses = refuted
        evidence.anchors = anchors
        return [evidence]

    def _discover_cross_channel_leaks(
        self,
        *,
        resource: Resource,
        tester_name: str,
        refusal_anchor: Anchor,
        same_tenant: bool,
        declared_channels: list[DeclaredChannel] | None,
    ) -> list[GridEvidence]:
        """P2 Grid Discovery: BY_ID was refused -> probe other channels for the same object."""
        declared_map = {d.name: d for d in (declared_channels or [])}
        leaks: list[GridEvidence] = []
        for cell in build_discovery_cells(resource=resource, declared_channels=declared_channels):
            m = self.executor.execute(
                cell,
                resource=resource,
                actor_name=tester_name,
                declared_channels=declared_map,
            )
            if m.outcome != CellOutcome.SHOWN:
                continue
            cross_anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                operation=refusal_anchor.operation,
                actor=tester_name,
                statuses=refusal_anchor.statuses,
                detail=f"Refused on {refusal_anchor.operation} but shown via {cell.channel}",
            )
            leaks.append(
                GridEvidence(
                    case_id=f"grid:discovery:{cell.channel}:{resource.resource_id}:{tester_name}",
                    operation=f"GET {resource.parent_path or resource.collection_path or resource.operation_path}",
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
