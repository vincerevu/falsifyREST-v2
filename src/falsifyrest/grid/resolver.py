"""Hypothesis falsification loop collecting server-refusal anchors on the 4-axis grid."""
from __future__ import annotations

from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    CellOutcome,
    Channel,
    DeclaredChannel,
    StateChange,
)
from falsifyrest.grid.hypotheses import ALLOWED_HYPOTHESES
from falsifyrest.grid.resolver_cases import CaseResolver
from falsifyrest.grid.resolver_support import (
    GridEvidence,
)
from falsifyrest.substrate.models import Operation, Resource


class GridResolver(CaseResolver):
    """Drives hypothesis falsification and cross-channel discovery over the 4-axis grid."""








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


