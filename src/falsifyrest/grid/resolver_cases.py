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
from falsifyrest.grid.primitives_support import resolve_actor_slots
from falsifyrest.grid.resolver_scope import ScopeResolver
from falsifyrest.grid.resolver_support import (
    GridEvidence,
    is_admin_actor,
)
from falsifyrest.grid.support import (
    apply_higher_role_refusal,
    higher_role_candidates,
    probe_higher_role,
    supported_hypotheses,
)
from falsifyrest.substrate.models import Actor, Anchor, Resource, ScopeEvidenceSource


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
        if action == Action.READ and primary_m.outcome == CellOutcome.UNAVAILABLE and str(
            primary_m.detail or ""
        ).startswith("OWNER_CONTROL_FAILED"):
            listed = self._own_listing_as_primary(resource, tester_name)
            if listed is not None:
                primary_cell, primary_m, op_key = listed
                case_id = f"grid:{op_key}:{resource.resource_id}:{tester_name}{suffix}"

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
            is_primary_item_op = (
                resource.operation_path.rstrip("/").endswith("}") and primary_cell.channel == Channel.BY_ID.value
            )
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
        tester_is_admin = is_admin_actor(tester_actor, tester_ident.server_role if tester_ident else None)
        owner_is_admin = is_admin_actor(owner_actor, owner_ident.server_role if owner_ident else None)
        tester_directly_refused = any(
            a.source == ScopeEvidenceSource.SERVER_REFUSAL and a.actor == tester_name
            for a in evidence.anchors
        )
        admin_entitled = not diff_tenant and tester_is_admin and not owner_is_admin and not tester_directly_refused
        if admin_entitled:
            evidence.alive_hypotheses.add(IntentHypothesis.ROLE_ENTITLED)
            evidence.refuted_hypotheses.discard(IntentHypothesis.ROLE_ENTITLED)
        self._settle_intent(
            evidence,
            owner_actor=owner_actor,
            tester_actor=tester_actor,
            diff_tenant=diff_tenant,
            admin_entitled=admin_entitled,
            write_changes=write_changes,
            write_method=write_method,
        )
        if admin_entitled:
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

    def _settle_intent(
        self,
        evidence: GridEvidence,
        *,
        owner_actor: Actor,
        tester_actor: Actor,
        diff_tenant: bool,
        admin_entitled: bool,
        write_changes: dict[str, Any] | None,
        write_method: str | None,
    ) -> None:
        """Say whose refusals speak for the tester, probe an in-scope higher role, then record supported intents."""
        if diff_tenant:
            evidence.relevant_actors = None
        else:
            slots = resolve_actor_slots(owner=owner_actor, tester=tester_actor, actors=self.actors)
            peer = slots.get(ActorSlot.PEER)
            evidence.relevant_actors = frozenset({tester_actor.name} | ({peer} if peer else set()))
        anchored = any(
            evidence.relevant_actors is None or a.actor in evidence.relevant_actors for a in evidence.anchors
        )
        if evidence.action in (Action.WRITE, Action.DELETE) and not admin_entitled and not anchored:
            candidates = higher_role_candidates(owner_actor, tester_actor, self.actors)
            measured, refusal = probe_higher_role(
                self.executor,
                resource=evidence.resource,
                candidates=candidates,
                action=evidence.action,
                write_changes=write_changes,
                write_method=write_method,
            )
            evidence.measurements.extend(m for m in measured if m is not refusal)
            if refusal is not None:
                apply_higher_role_refusal(evidence, refusal)
        evidence.supported_hypotheses = supported_hypotheses(evidence, admin_entitled=admin_entitled)

    def _own_listing_as_primary(self, resource: Resource, tester_name: str) -> tuple[Cell, Any, str] | None:
        """When the item route gives the owner nothing (404/500 on a record that exists), read the record
        through its own collection listing instead: ``(cell, measurement, "GET <listing template>")``."""
        path = resource.collection_path
        listing_op = self.executor.openapi.match_path("GET", path) if path else None
        if listing_op is None or listing_op.path == resource.operation_path:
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
