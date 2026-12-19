"""Cell execution primitives dispatching every 4-axis cell through engine.experiment."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.grant_revoke import grant_cleanup_tags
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
from falsifyrest.grid.cell_mutation import MutationCells
from falsifyrest.grid.primitives_support import (
    CellMeasurement,
)
from falsifyrest.grounding.routes import match_normalized_prefix
from falsifyrest.substrate.models import (
    Anchor,
    Operation,
    Resource,
    ScopeEvidenceSource,
)
from falsifyrest.substrate.openapi import generate_multipart, generate_payload


class CellExecutor(MutationCells):
    """Executes any 4-axis grid Cell using the unified ExperimentRunner and FixtureManager."""



    def execute(
        self,
        cell: Cell,
        *,
        resource: Resource,
        actor_name: str,
        declared_channels: dict[str, DeclaredChannel] | None = None,
        lifecycle_pair: LifecycleGrantPair | None = None,
        write_changes: dict[str, Any] | None = None,
        write_method: str | None = None,
    ) -> CellMeasurement:
        if cell.state == StateChange.MEMBERSHIP_REVOKED:
            return self._execute_lifecycle_revoke(cell, resource=resource, actor_name=actor_name, pair=lifecycle_pair)

        if cell.state in (StateChange.ACCESS_FIELD_RESTRICT, StateChange.ACCESS_FIELD_OPEN):
            return self._execute_access_field_state(cell, resource=resource, actor_name=actor_name)

        if cell.action == Action.WRITE:
            return self._execute_write(
                cell,
                resource=resource,
                actor_name=actor_name,
                changes_override=write_changes,
                method_override=write_method,
            )

        if cell.action == Action.DELETE:
            return self._execute_delete(cell, resource=resource, actor_name=actor_name)

        return self._execute_read_channel(
            cell,
            resource=resource,
            actor_name=actor_name,
            declared_channels=declared_channels or {},
        )

    def execute_post_action(
        self,
        *,
        resource: Resource,
        actor_name: str,
        action_op: Operation,
        shared_parent: bool = False,
    ) -> CellMeasurement:
        """Execute a controlled POST sub-action (e.g. ``POST /api/items/{id}/archive``).

        A route outside the item's path chain whose one parameter is the item's id (``POST /jobs/{fooId}``,
        ``grid.seed_value_binding``) is filled with the fixture's id. ``shared_parent`` (``grid.shared_parent_actions``):
        the tester acts on ``resource`` itself, an object it already reads, instead of on fresh fixtures."""
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=Action.WRITE)
        if not resource.collection_path or not self.disposable:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="POST_ACTION_UNAVAILABLE")

        orphan_param = (
            action_op.path_params[0]
            if len(action_op.path_params) == 1 and match_normalized_prefix(action_op.path, resource.operation_path) is None
            else None
        )
        suffix = action_op.path.rstrip("/").split("/")[-1]
        body = generate_payload(action_op.request_schema, seed=f"act_{suffix}") if action_op.request_schema else {}
        files = None
        if (
            getattr(self.fixtures, "deep_payloads", False) and getattr(self.fixtures, "deep_action_bodies", True)
            and action_op.request_schema
        ):
            body, files = self._deep_action_body(action_op, resource.owner, body, f"act_{suffix}")
        outcome = self.runner.run_post_action(
            owner=resource.owner,
            tester=actor_name,
            collection_path=resource.collection_path,
            action_suffix=suffix,
            body=body if isinstance(body, dict) else {},
            repetitions=2,
            disposable=self.disposable,
            tag=f"cell:{action_op.method.upper()}_ACTION:{suffix}",
            method=action_op.method,
            files=files,
            action_template=action_op.path if orphan_param else None,
            action_param=orphan_param,
            target=resource if shared_parent else None,
            revoke_grants=shared_parent and self.revoke_grants,
        )
        cleanup_tags = grant_cleanup_tags(outcome.metadata.get("grant_cleanup"))
        if outcome.reproduced_effect:
            return self._with_objects(CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="POST_ACTION_REPRODUCED_SHARED_PARENT" if shared_parent else "POST_ACTION_REPRODUCED",
                evidence_tags=(
                    (*outcome.evidence_tags, "shared_parent", *cleanup_tags) if shared_parent else outcome.evidence_tags
                ),
            ), outcome)
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=action_op.key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail=f"sub-action {action_op.key} denied repeatedly",
            )
            return self._with_objects(CellMeasurement(
                cell,
                actor_name,
                CellOutcome.WITHHELD,
                anchor=anchor,
                statuses=outcome.treatment_statuses,
                detail="POST_ACTION_DENIED",
                evidence_tags=cleanup_tags,
            ), outcome)
        return CellMeasurement(
            cell, actor_name, CellOutcome.UNAVAILABLE, statuses=outcome.treatment_statuses, detail=outcome.reason,
            evidence_tags=cleanup_tags,
        )

    def execute_reference_create(
        self,
        *,
        resource: Resource,
        actor_name: str,
        create_op: Operation,
        field: str,
        value: Any,
    ) -> CellMeasurement:
        """A create whose body field ``field`` references the owner's record ``resource`` (``POST /notes`` with
        ``folderId`` = the owner's folder), the owner's own create with that reference being the control."""
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=Action.WRITE)
        if not self.disposable:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="REFERENCE_CREATE_UNAVAILABLE")
        outcome = self.runner.run_reference_create(
            owner=resource.owner,
            tester=actor_name,
            collection_path=create_op.path,
            field=field,
            value=value,
            disposable=self.disposable,
        )
        if outcome.reproduced_effect:
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="REFERENCE_CREATE_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            )
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=create_op.key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail=f"create {create_op.key} referencing {resource.resource_id} through {field} denied repeatedly",
            )
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.WITHHELD,
                anchor=anchor,
                statuses=outcome.treatment_statuses,
                detail="REFERENCE_CREATE_DENIED",
            )
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, statuses=outcome.treatment_statuses,
                               detail=outcome.reason)

    def _deep_action_body(
        self, action_op: Operation, owner: str, body: Any, seed: str
    ) -> tuple[Any, dict[str, tuple[str, bytes, str]] | None]:
        """Deep payloads: an action body whose references are the owner's own records (made-up optional ones
        dropped), or a multipart form with a file part when the spec takes an upload."""
        media = (action_op.request_media_type or "").lower()
        props = action_op.request_schema.get("properties") if isinstance(action_op.request_schema, dict) else None
        binary = isinstance(props, dict) and any(
            isinstance(p, dict) and str(p.get("format", "")).lower() == "binary" for p in props.values()
        )
        if "multipart/form-data" in media or binary:
            form, files = generate_multipart(action_op.request_schema, seed=seed)
            return form, files
        if isinstance(body, dict):
            body = self.fixtures._fill_foreign_keys(action_op, owner, body, collection_path=None, seed=seed)
        return body, None

    def _dedicated_parent(
        self, parent: Resource, paths: tuple[str, ...]
    ) -> tuple[Any, list[str]]:
        """A fresh parent of the same collection and owner, and ``paths`` re-pointed at it (empty if a path does not
        start with the shared parent's item path)."""
        prefix = parent.item_path.split("?", 1)[0].rstrip("/")
        if not parent.collection_path or not prefix or not all(p.startswith(prefix + "/") for p in paths):
            return None, []
        fx = self.fixtures.create_fixture(
            owner=parent.owner,
            collection_path=parent.collection_path,
            parent_id=parent.parent_id,
            parent_path=parent.parent_path,
        )
        if fx is None:
            return None, []
        new_prefix = fx.resource.item_path.split("?", 1)[0].rstrip("/")
        return fx, [new_prefix + p[len(prefix):] for p in paths]

    def execute_association(
        self,
        *,
        parent_resource: Resource,
        actor_name: str,
        assoc_op: Operation,
        assoc_path: str,
        fallback_paths: tuple[str, ...] = (),
    ) -> CellMeasurement:
        """Execute a controlled 2-param association POST/DELETE experiment on ``assoc_path``."""
        act = Action.DELETE if assoc_op.method.upper() == "DELETE" else Action.WRITE
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=act)
        if not self.disposable:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="ASSOC_UNAVAILABLE")

        body = generate_payload(assoc_op.request_schema, seed="assoc") if assoc_op.request_schema else None
        dedicated = None
        if self.dedicated_fixtures and act == Action.DELETE:
            # Never remove a link from a shared parent: re-point the paths at a parent created for this cell.
            dedicated, moved = self._dedicated_parent(parent_resource, (assoc_path, *fallback_paths))
            if dedicated is None or not moved:
                return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="ASSOC_DELETE_NO_DEDICATED_PARENT")
            assoc_path, fallback_paths = moved[0], tuple(moved[1:])
        try:
            outcome = self.runner.run_association(
                owner=parent_resource.owner,
                tester=actor_name,
                method=assoc_op.method,
                assoc_path=assoc_path,
                fallback_paths=fallback_paths,
                body=body if isinstance(body, dict) else None,
                repetitions=2,
                disposable=self.disposable,
                tag=f"cell:ASSOC:{assoc_op.method.upper()}",
                require_restorable=dedicated is not None,
            )
        finally:
            if dedicated is not None:
                self.fixtures.cleanup(dedicated)
        if outcome.reproduced_effect:
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail=f"ASSOC_{assoc_op.method.upper()}_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            )
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=assoc_op.key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail=f"Association {assoc_op.key} denied repeatedly",
            )
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.WITHHELD,
                anchor=anchor,
                statuses=outcome.treatment_statuses,
                detail="ASSOC_DENIED",
            )
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, statuses=outcome.treatment_statuses, detail=outcome.reason)













