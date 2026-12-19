"""Write, delete, access-field state and lifecycle-revoke cells."""
from __future__ import annotations

from typing import Any

from falsifyrest.grid.axes import (
    Cell,
    CellOutcome,
    LifecycleGrantPair,
    StateChange,
)
from falsifyrest.grid.cell_read import ReadCells
from falsifyrest.grid.primitives_support import (
    CellMeasurement,
)
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import (
    Anchor,
    Probe,
    Resource,
    ScopeEvidenceSource,
)


class MutationCells(ReadCells):
    """Write, delete, access-field state and lifecycle-revoke cells."""

    def _execute_write(
        self,
        cell: Cell,
        *,
        resource: Resource,
        actor_name: str,
        changes_override: dict[str, Any] | None = None,
        method_override: str | None = None,
    ) -> CellMeasurement:
        if not resource.collection_path or not self.disposable:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="WRITE_UNAVAILABLE")

        method: str | None
        if method_override and changes_override:
            method, changes = method_override, changes_override
        else:
            method, changes = self._pick_write_mutation(resource)
        if not method or not changes:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="NO_WRITABLE_FIELD")

        outcome = self.runner.run_write(
            owner=resource.owner,
            tester=actor_name,
            collection_path=resource.collection_path,
            changes=changes,
            method=method,
            repetitions=2,
            disposable=self.disposable,
            tag=f"cell:WRITE:{cell.actor_slot.value}",
            parent_id=resource.parent_id,
            parent_path=resource.parent_path,
        )
        op_key = f"{method} {resource.operation_path}"
        if outcome.reproduced_effect:
            return self._with_objects(CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="WRITE_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            ), outcome)
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=op_key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail="Write denied repeatedly",
            )
            return self._with_objects(CellMeasurement(cell, actor_name, CellOutcome.WITHHELD, anchor=anchor, statuses=outcome.treatment_statuses, detail="WRITE_DENIED"), outcome)
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, statuses=outcome.treatment_statuses, detail=outcome.reason)

    def _execute_delete(self, cell: Cell, *, resource: Resource, actor_name: str) -> CellMeasurement:
        if not resource.collection_path or not self.disposable:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="DELETE_UNAVAILABLE")

        outcome = self.runner.run_delete(
            owner=resource.owner,
            tester=actor_name,
            collection_path=resource.collection_path,
            repetitions=2,
            disposable=self.disposable,
            tag=f"cell:DELETE:{cell.actor_slot.value}",
            parent_id=resource.parent_id,
            parent_path=resource.parent_path,
        )
        op_key = f"DELETE {resource.operation_path}"
        if outcome.reproduced_effect:
            return self._with_objects(CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="DELETE_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            ), outcome)
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=op_key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail="Delete denied repeatedly",
            )
            return self._with_objects(CellMeasurement(cell, actor_name, CellOutcome.WITHHELD, anchor=anchor, statuses=outcome.treatment_statuses, detail="DELETE_DENIED"), outcome)
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, statuses=outcome.treatment_statuses, detail=outcome.reason)

    def _execute_access_field_state(self, cell: Cell, *, resource: Resource, actor_name: str) -> CellMeasurement:
        """P1 state cell: create fresh object, compare actor reachability between OPEN and RESTRICTED."""
        if not self.disposable or not resource.collection_path:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="STATE_UNAVAILABLE")
        field_plan = self._find_access_field_plan(resource)
        if field_plan is None:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="NO_ACCESS_FIELD_IN_SCHEMA")
        field_name, open_val, restricted_val = field_plan

        first_val, second_val = (
            (open_val, restricted_val)
            if cell.state == StateChange.ACCESS_FIELD_RESTRICT
            else (restricted_val, open_val)
        )
        if not self.client.budget.can_afford(8):
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="BUDGET_INSUFFICIENT")

        with self.fixtures.managed_fixture(
            owner=resource.owner,
            collection_path=resource.collection_path,
            overrides={field_name: first_val},
        ) as fx:
            if fx is None:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="STATE_FIXTURE_FAILED")
            first_out = self.runner.run_read(resource=fx.resource, tester=actor_name, repetitions=2, tag="cell:state_1")
            mut = self.fixtures.mutate_fixture(fx, actor=resource.owner, changes={field_name: second_val}, tag="cell:state_toggle")
            if mut is None or not mut.is_2xx:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="STATE_MUTATION_FAILED")
            second_out = self.runner.run_read(resource=fx.resource, tester=actor_name, repetitions=2, tag="cell:state_2")

        open_out, rest_out = (
            (first_out, second_out)
            if cell.state == StateChange.ACCESS_FIELD_RESTRICT
            else (second_out, first_out)
        )
        if open_out.reproduced_effect and rest_out.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.STATE_RESTRICTION,
                operation=f"GET {resource.operation_path}",
                actor=actor_name,
                statuses=rest_out.treatment_statuses,
                detail=f"Field {field_name!r} restricts access ({open_val!r} -> {restricted_val!r})",
            )
            return CellMeasurement(cell, actor_name, CellOutcome.FOLLOWS_STATE, anchor=anchor, statuses=rest_out.treatment_statuses, detail=f"FOLLOWS_{field_name}")
        if open_out.reproduced_effect and rest_out.reproduced_effect:
            return CellMeasurement(cell, actor_name, CellOutcome.IGNORES_STATE, statuses=rest_out.treatment_statuses, detail=f"IGNORES_{field_name}")
        if open_out.reproduced_denial and rest_out.reproduced_denial:
            return CellMeasurement(cell, actor_name, CellOutcome.WITHHELD, statuses=rest_out.treatment_statuses, detail="WITHHELD_BOTH_STATES")
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="STATE_INCONCLUSIVE")

    def _execute_lifecycle_revoke(
        self,
        cell: Cell,
        *,
        resource: Resource,
        actor_name: str,
        pair: LifecycleGrantPair | None,
    ) -> CellMeasurement:
        """C4 lifecycle cell: create -> grant -> control(2x) -> revoke -> retry(2x) -> cleanup."""
        if not self.disposable or pair is None or not resource.collection_path:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="LIFECYCLE_UNAVAILABLE")
        member_id = self.identity.verify(actor_name)
        if member_id is None:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="MEMBER_IDENTITY_UNVERIFIED")
        if not self.client.budget.can_afford(10):
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="BUDGET_INSUFFICIENT")

        with self.fixtures.managed_fixture(
            owner=resource.owner,
            collection_path=resource.collection_path,
        ) as fx:
            if fx is None:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="LIFECYCLE_FIXTURE_FAILED")

            grant_path = self._fill_lifecycle_path(pair.grant_path, fx.resource.resource_id, member_id.principal)
            revoke_path = self._fill_lifecycle_path(pair.revoke_path, fx.resource.resource_id, member_id.principal)
            grant_body = {pair.member_field: member_id.principal, **pair.extra_body}

            try:
                grant_obs = self.client.send(
                    Probe(self._next_id("grant"), resource.owner, pair.grant_method, grant_path, body=grant_body, tag="lifecycle_grant")
                )
            except ProtectedOperationError:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="GRANT_PROTECTED")
            if not grant_obs.is_2xx:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail=f"GRANT_FAILED:{grant_obs.status_code}")

            # Positive control: member must succeed twice AFTER grant.
            ctrl_granted = self.runner.run_read(resource=fx.resource, tester=actor_name, repetitions=2, tag="lifecycle_control")
            if not ctrl_granted.reproduced_effect:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="GRANT_CONTROL_FAILED")

            try:
                revoke_obs = self.client.send(
                    Probe(self._next_id("revoke"), resource.owner, pair.revoke_method, revoke_path, tag="lifecycle_revoke")
                )
            except ProtectedOperationError:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="REVOKE_PROTECTED")
            if not revoke_obs.is_2xx:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail=f"REVOKE_FAILED:{revoke_obs.status_code}")

            # Treatment: member retries twice AFTER revoke.
            after_revoke = self.runner.run_read(resource=fx.resource, tester=actor_name, repetitions=2, tag="lifecycle_after_revoke")

        if after_revoke.reproduced_effect:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.REVOKED_ACCESS_PERSISTS,
                operation=f"GET {resource.operation_path}",
                actor=actor_name,
                statuses=after_revoke.treatment_statuses,
                detail=f"Access persisted after {pair.revoke_method} {pair.revoke_path}",
            )
            return CellMeasurement(
                cell=cell,
                actor=actor_name,
                outcome=CellOutcome.SHOWN,
                anchor=anchor,
                statuses=after_revoke.treatment_statuses,
                detail="REVOKED_ACCESS_PERSISTS",
            )
        if after_revoke.reproduced_denial:
            return CellMeasurement(
                cell=cell,
                actor=actor_name,
                outcome=CellOutcome.WITHHELD,
                statuses=after_revoke.treatment_statuses,
                detail="REVOKE_ENFORCED",
            )
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail=after_revoke.reason)
