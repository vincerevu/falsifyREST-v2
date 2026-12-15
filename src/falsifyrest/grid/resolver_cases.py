"""Resolution of read, write, delete and lifecycle cases."""
from __future__ import annotations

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
from falsifyrest.grid.primitives_support import CellMeasurement, resolve_actor_slots
from falsifyrest.grid.resolver_scope import ScopeResolver
from falsifyrest.grid.resolver_support import (
    GridEvidence,
    is_admin_actor,
)
from falsifyrest.grid.support import lower_role_refused, supported_hypotheses
from falsifyrest.substrate.models import Actor, Anchor, Resource, ScopeEvidenceSource

_METHOD_OF = {Action.READ: "GET", Action.WRITE: "PATCH", Action.DELETE: "DELETE"}


def _same_tenant(owner: Actor, tester: Actor) -> bool:
    return owner.tenant is not None and tester.tenant is not None and owner.tenant == tester.tenant


def _different_tenant(owner: Actor, tester: Actor) -> bool:
    return owner.tenant is not None and tester.tenant is not None and owner.tenant != tester.tenant


class CaseResolver(ScopeResolver):
    """Resolution of read, write, delete and lifecycle cases."""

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
        primary_cell, primary_m, op_key = self._measure_primary(
            resource, tester_name, action, write_changes=write_changes, write_method=write_method
        )
        suffix = f":{case_suffix}" if case_suffix else ""
        evidence = GridEvidence(
            case_id=f"grid:{op_key}:{resource.resource_id}:{tester_name}{suffix}",
            operation=op_key,
            resource=resource,
            tester=tester_name,
            action=action,
            primary_outcome=primary_m.outcome,
            primary_statuses=primary_m.statuses,
            spec_requires_auth=spec_requires_auth,
            same_tenant=_same_tenant(owner_actor, tester_actor),
            tester_anonymous=tester_actor.anonymous,
            measurements=[primary_m],
            evidence_tags=list(primary_m.evidence_tags),
            query=dict(primary_m.query),
            detail=primary_m.detail,
        )
        if primary_m.outcome == CellOutcome.UNAVAILABLE:
            return [evidence]
        if primary_m.outcome == CellOutcome.WITHHELD:
            return self._refused_primary(evidence, primary_cell, primary_m, declared_channels=declared_channels)
        if tester_actor.anonymous:
            return [self._anonymous_primary(evidence, owner_actor, tester_actor, primary_m)]
        return self._shown_primary(
            evidence,
            owner_actor=owner_actor,
            tester_actor=tester_actor,
            primary_cell=primary_cell,
            primary_statuses=primary_m.statuses,
            declared_channels=declared_channels,
            write_changes=write_changes,
            write_method=write_method,
        )

    def _measure_primary(
        self,
        resource: Resource,
        tester_name: str,
        action: Action,
        *,
        write_changes: dict[str, Any] | None,
        write_method: str | None,
    ) -> tuple[Cell, CellMeasurement, str]:
        """Measure (TESTER, BY_ID, DEFAULT, action); a READ the owner cannot do by id falls back to its listing."""
        method = write_method.upper() if (action == Action.WRITE and write_method) else _METHOD_OF[action]
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=action)
        measurement = self.executor.execute(
            cell, resource=resource, actor_name=tester_name, write_changes=write_changes, write_method=write_method
        )
        owner_control_failed = str(measurement.detail or "").startswith("OWNER_CONTROL_FAILED")
        if action == Action.READ and measurement.outcome == CellOutcome.UNAVAILABLE and owner_control_failed:
            listed = self._own_listing_as_primary(resource, tester_name)
            if listed is not None:
                return listed
        return cell, measurement, f"{method} {resource.operation_path}"

    def _refused_primary(
        self,
        evidence: GridEvidence,
        primary_cell: Cell,
        primary_m: CellMeasurement,
        *,
        declared_channels: list[DeclaredChannel] | None,
    ) -> list[GridEvidence]:
        """The server refused the tester by id: that case is SUPPORTED; a READ then looks for the same object
        on other channels (P2 discovery)."""
        if primary_m.anchor is not None:
            evidence.anchors.append(primary_m.anchor)
        resource = evidence.resource
        is_item_op = resource.operation_path.rstrip("/").endswith("}") and primary_cell.channel == Channel.BY_ID.value
        if evidence.action != Action.READ or not is_item_op or primary_m.anchor is None or evidence.tester_anonymous:
            return [evidence]
        detail_keys = primary_m.control_keys
        if not detail_keys and isinstance(resource.body, dict):
            detail_keys = frozenset(str(k).lower() for k in resource.body)
        leaks = self._discover_cross_channel_leaks(
            resource=resource,
            tester_name=evidence.tester,
            refusal_anchor=primary_m.anchor,
            same_tenant=evidence.same_tenant,
            declared_channels=declared_channels,
            detail_keys=detail_keys,
        )
        return [evidence, *leaks]

    def _anonymous_primary(
        self, evidence: GridEvidence, owner_actor: Actor, tester_actor: Actor, primary_m: CellMeasurement
    ) -> GridEvidence:
        """An anonymous success: anchored by the spec's auth requirement, or by a refusal on the collection."""
        spec_requires_auth = evidence.spec_requires_auth
        evidence.alive_hypotheses = initial_hypotheses(
            owner_actor, tester_actor, spec_requires_auth=spec_requires_auth, action=evidence.action
        )
        evidence.refuted_hypotheses = set()
        resource = evidence.resource
        if spec_requires_auth is True:
            evidence.anchors.append(
                Anchor(
                    kind="SPEC_AUTHENTICATION",
                    source=None,
                    operation=evidence.operation,
                    actor=evidence.tester,
                    statuses=primary_m.statuses,
                    detail="Anonymous access succeeded on OpenAPI auth-required operation",
                )
            )
        elif evidence.action in (Action.WRITE, Action.DELETE) and (resource.collection_path or resource.parent_path):
            # Spec omits security on a mutation: a refusal of anonymous on the collection listing anchors it.
            listing = self._anonymous_listing(evidence)
            if listing.anchor is not None:
                evidence.anchors.append(listing.anchor)
        elif evidence.action == Action.READ and resource.parent_path:
            # Embedded child read with spec security omitted: the parent collection refusing anonymous anchors it.
            listing = self._anonymous_listing(evidence)
            if listing.anchor is not None and listing.anchor.source == ScopeEvidenceSource.SERVER_REFUSAL:
                evidence.anchors.append(
                    Anchor(
                        kind="SERVER_REFUSAL",
                        source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                        operation=listing.anchor.operation,
                        actor=evidence.tester,
                        statuses=listing.anchor.statuses,
                        detail=(
                            f"Anonymous refused on parent collection {listing.anchor.operation} "
                            f"but read child via {evidence.operation}"
                        ),
                    )
                )
        return evidence

    def _anonymous_listing(self, evidence: GridEvidence) -> CellMeasurement:
        cell = Cell(actor_slot=ActorSlot.ANONYMOUS, channel=Channel.LISTING.value, state=StateChange.DEFAULT,
                    action=Action.READ)
        measurement = self.executor.execute(cell, resource=evidence.resource, actor_name=evidence.tester)
        evidence.measurements.append(measurement)
        return measurement

    def _shown_primary(
        self,
        evidence: GridEvidence,
        *,
        owner_actor: Actor,
        tester_actor: Actor,
        primary_cell: Cell,
        primary_statuses: tuple[int, ...],
        declared_channels: list[DeclaredChannel] | None,
        write_changes: dict[str, Any] | None,
        write_method: str | None,
    ) -> list[GridEvidence]:
        """An authenticated success: falsify the allowed intents, settle which ones the evidence supports,
        then add owner-field evidence and, for a READ, the owner-filter discovery."""
        resource = evidence.resource
        scope = self._resolve_scope(
            resource=resource,
            owner_actor=owner_actor,
            tester_actor=tester_actor,
            action=evidence.action,
            spec_requires_auth=evidence.spec_requires_auth,
            declared_channels=declared_channels,
            primary_cell=primary_cell,
            write_changes=write_changes,
            write_method=write_method,
        )
        evidence.measurements.extend(scope.measurements)
        evidence.alive_hypotheses = set(scope.alive)
        evidence.refuted_hypotheses = set(scope.refuted)
        evidence.anchors = list(scope.anchors)
        admin_entitled = self._admin_entitled(evidence, owner_actor, tester_actor)
        if admin_entitled:
            evidence.alive_hypotheses.add(IntentHypothesis.ROLE_ENTITLED)
            evidence.refuted_hypotheses.discard(IntentHypothesis.ROLE_ENTITLED)
        evidence.relevant_actors = self._relevant_actors(owner_actor, tester_actor)
        if not admin_entitled:
            self._measure_tester_listing_for_role_line(evidence, tester_actor)
        evidence.supported_hypotheses = supported_hypotheses(evidence, admin_entitled=admin_entitled)
        if admin_entitled:
            return [evidence]
        self._attach_owner_field_evidence(
            evidence,
            resource=resource,
            tester_name=evidence.tester,
            op_key=evidence.operation,
            primary_statuses=primary_statuses,
        )
        if evidence.action != Action.READ:
            return [evidence]
        leak = self._discover_owner_filter_leak(
            resource=resource,
            tester_name=evidence.tester,
            same_tenant=evidence.same_tenant,
            scope=scope,
            declared_channels=declared_channels,
        )
        return [evidence] if leak is None else [evidence, leak]

    def _measure_tester_listing_for_role_line(self, evidence: GridEvidence, tester_actor: Actor) -> None:
        """A role line (a lower role refused) entitles the tester only to items in the tester's scope: measure the
        tester's own listing when the scope step did not, so the item itself shows whether it is in that scope."""
        resource = evidence.resource
        if not resource.collection_path or not lower_role_refused(evidence):
            return
        if any(m.cell.actor_slot == ActorSlot.TESTER and m.cell.channel == Channel.LISTING.value
               for m in evidence.measurements):
            return
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.LISTING.value, state=StateChange.DEFAULT,
                    action=Action.READ)
        m = self.executor.execute(cell, resource=resource, actor_name=tester_actor.name)
        evidence.measurements.append(m)
        if m.anchor is not None:
            evidence.anchors.append(m.anchor)
        for hyp in list(evidence.alive_hypotheses):
            if refutes(predict(cell, hyp, spec_requires_auth=evidence.spec_requires_auth), m.outcome):
                evidence.alive_hypotheses.discard(hyp)
                evidence.refuted_hypotheses.add(hyp)

    def _admin_entitled(self, evidence: GridEvidence, owner_actor: Actor, tester_actor: Actor) -> bool:
        """Privilege direction: inside one tenant, an admin reaching a non-admin's object is expected
        administration, unless the server refused that admin itself."""
        if _different_tenant(owner_actor, tester_actor):
            return False
        tester_ident = self.executor.identity.verify(tester_actor.name)
        owner_ident = self.executor.identity.verify(owner_actor.name)
        tester_is_admin = is_admin_actor(tester_actor, tester_ident.server_role if tester_ident else None)
        owner_is_admin = is_admin_actor(owner_actor, owner_ident.server_role if owner_ident else None)
        refused_itself = any(
            a.source == ScopeEvidenceSource.SERVER_REFUSAL and a.actor == tester_actor.name for a in evidence.anchors
        )
        return tester_is_admin and not owner_is_admin and not refused_itself

    def _relevant_actors(self, owner_actor: Actor, tester_actor: Actor) -> frozenset[str] | None:
        """Whose refusals speak for the tester's own standing: the tester and a same-rank peer. ``None`` when the
        tester is in another tenant, where no standing is established and every anchor is kept."""
        if _different_tenant(owner_actor, tester_actor):
            return None
        slots = resolve_actor_slots(owner=owner_actor, tester=tester_actor, actors=self.actors)
        peer = slots.get(ActorSlot.PEER)
        return frozenset({tester_actor.name} | ({peer} if peer else set()))

    def _own_listing_as_primary(self, resource: Resource, tester_name: str) -> tuple[Cell, Any, str] | None:
        """When the item route gives the owner nothing (404/500 on a record that exists), read the record
        through its own collection listing instead: ``(cell, measurement, "GET <listing template>")``."""
        path = resource.collection_path
        listing_op = self.executor.openapi.match_path("GET", path) if path else None
        if not path or listing_op is None or listing_op.path == resource.operation_path:
            return None
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.LISTING.value, state=StateChange.DEFAULT,
                    action=Action.READ)
        measurement = self.executor.measure_read_at(
            cell,
            actor_name=tester_name,
            target_resource=resource,
            path=path,
            query=None,
            is_listing_channel=True,
            collection_mode=True,
        )
        if measurement.outcome == CellOutcome.UNAVAILABLE:
            return None
        return cell, measurement, f"GET {listing_op.path}"

    def resolve_lifecycle_case(
        self,
        *,
        resource: Resource,
        tester_name: str,
        pair: LifecycleGrantPair,
    ) -> GridEvidence:
        """C4 Lifecycle cell: verify whether access persists after membership revocation."""
        same_tenant = _same_tenant(self.actors[resource.owner], self.actors[tester_name])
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
