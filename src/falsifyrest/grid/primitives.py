"""Cell execution primitives dispatching every 4-axis cell through engine.experiment."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.engine.experiment import ExperimentRunner
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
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
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.priors.naming import HIGH_PRIVILEGE_ROLE_WORDS, LOW_PRIVILEGE_ROLE_WORDS, NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import (
    PRIMARY_ID_KEYS,
    Actor,
    Anchor,
    Operation,
    Probe,
    Resource,
    ScopeEvidenceSource,
    extract_collection_list,
    unwrap_object,
)
from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload

_PREFERRED_EDIT_TEXT_FIELDS: frozenset[str] = frozenset(
    {"title", "name", "notes", "description", "content", "label", "summary", "comment", "text", "body"}
)


@dataclass(frozen=True)
class CellMeasurement:
    """Measured outcome of running one grid Cell."""

    cell: Cell
    actor: str
    outcome: CellOutcome
    anchor: Anchor | None = None
    statuses: tuple[int, ...] = ()
    detail: str = ""
    evidence_tags: tuple[str, ...] = ()
    query: dict[str, Any] = field(default_factory=dict)
    control_keys: frozenset[str] = frozenset()
    matched_item_keys: frozenset[str] = frozenset()
    matched_item_string_keys: frozenset[str] = frozenset()


def _extract_object_keys(body_json: Any) -> frozenset[str]:
    source = unwrap_object(body_json)
    return frozenset(str(k).lower() for k in source) if source is not None else frozenset()


_PAGINATION_PAGE_SIZES: frozenset[int] = frozenset({20, 25, 30, 50, 100, 200, 250, 500, 1000})


def _looks_paginated_truncated(obs: Any) -> bool:
    """Return True if a 2xx listing response shows pagination truncation (omission may be on page 2+)."""
    if not obs.is_2xx or not obs.is_json or obs.is_html:
        return False
    body = obs.body_json
    items = extract_collection_list(body)
    if items is None:
        return False
    count = len(items)
    if isinstance(body, dict):
        for key in ("next", "nextPageToken", "next_page_token", "next_cursor", "nextCursor"):
            val = body.get(key)
            if isinstance(val, str) and val.strip():
                return True
        if body.get("has_more") is True or body.get("hasMore") is True or body.get("hasNextPage") is True:
            return True
        for total_key in ("total", "count", "total_count", "totalCount"):
            total_val = body.get(total_key)
            if isinstance(total_val, int) and not isinstance(total_val, bool) and total_val > count:
                return True
    return count in _PAGINATION_PAGE_SIZES


def _extract_matched_listing_item(observations: tuple[Any, ...], resource_id: str) -> tuple[frozenset[str], frozenset[str]]:
    """Return ``(all_keys, non_empty_string_keys)`` of the listing item matching ``resource_id``."""
    for obs in observations:
        if not obs.is_2xx or not obs.is_json or obs.is_html:
            continue
        items = extract_collection_list(obs.body_json)
        if not items:
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            for pk in PRIMARY_ID_KEYS:
                val = item.get(pk)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip() == resource_id:
                    all_keys = frozenset(str(k).lower() for k in item)
                    str_keys = frozenset(
                        str(k).lower() for k, v in item.items() if isinstance(v, str) and v.strip()
                    )
                    return all_keys, str_keys
    return frozenset(), frozenset()


_READONLY_ROLE_WORDS: tuple[str, ...] = ("guest", "viewer", "reader", "readonly", "read_only", "observer", "auditor")


def _role_rank(role: str) -> int:
    low = role.lower()
    if any(w in low for w in HIGH_PRIVILEGE_ROLE_WORDS):
        return 3
    if any(w in low for w in _READONLY_ROLE_WORDS):
        return 0
    if any(w in low for w in LOW_PRIVILEGE_ROLE_WORDS):
        return 1
    return 2


def resolve_actor_slots(
    *,
    owner: Actor,
    tester: Actor,
    actors: dict[str, Actor],
) -> dict[ActorSlot, str]:
    """Bind each abstract ``ActorSlot`` to a concrete configured actor name when available."""
    slots: dict[ActorSlot, str] = {
        ActorSlot.TESTER: tester.name,
        ActorSlot.ANONYMOUS: "anonymous",
    }
    tester_rank = _role_rank(tester.role)
    lowest_rank: int | None = None
    for name, candidate in actors.items():
        if candidate.anonymous or name in (owner.name, tester.name):
            continue
        same_tenant = owner.tenant is not None and candidate.tenant == owner.tenant
        diff_tenant = owner.tenant is not None and candidate.tenant is not None and candidate.tenant != owner.tenant
        if diff_tenant and ActorSlot.OUTSIDER not in slots:
            slots[ActorSlot.OUTSIDER] = name
        elif same_tenant:
            cand_rank = _role_rank(candidate.role)
            if cand_rank < tester_rank and (lowest_rank is None or cand_rank < lowest_rank):
                lowest_rank = cand_rank
                slots[ActorSlot.LOWER_ROLE] = name
            elif cand_rank == tester_rank and ActorSlot.PEER not in slots:
                slots[ActorSlot.PEER] = name
    return slots


class CellExecutor:
    """Executes any 4-axis grid Cell using the unified ExperimentRunner and FixtureManager."""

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
    ) -> CellMeasurement:
        """Execute a controlled POST sub-action (e.g. ``POST /api/items/{id}/archive``)."""
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT, action=Action.WRITE)
        if not resource.collection_path or not self.disposable:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="POST_ACTION_UNAVAILABLE")

        suffix = action_op.path.rstrip("/").split("/")[-1]
        body = generate_payload(action_op.request_schema, seed=f"act_{suffix}") if action_op.request_schema else {}
        outcome = self.runner.run_post_action(
            owner=resource.owner,
            tester=actor_name,
            collection_path=resource.collection_path,
            action_suffix=suffix,
            body=body if isinstance(body, dict) else {},
            repetitions=2,
            disposable=self.disposable,
            tag=f"cell:POST_ACTION:{suffix}",
        )
        if outcome.reproduced_effect:
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="POST_ACTION_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            )
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=action_op.key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail=f"POST sub-action {action_op.key} denied repeatedly",
            )
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.WITHHELD,
                anchor=anchor,
                statuses=outcome.treatment_statuses,
                detail="POST_ACTION_DENIED",
            )
        return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, statuses=outcome.treatment_statuses, detail=outcome.reason)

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
        )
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
            anc = pool.find(cur.parent_id) if pool is not None else None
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
            query = dict(decl.query) if decl.query else None

        if not path:
            return CellMeasurement(cell, actor_name, CellOutcome.UNAVAILABLE, detail="CHANNEL_UNAVAILABLE")

        use_collection_mode = (
            cell.channel in (Channel.LISTING.value, Channel.OWNER_FILTER.value)
            or cell.channel in declared_channels
        )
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

        control_keys = (
            _extract_object_keys(outcome.control_observation.body_json)
            if outcome.control_observation is not None and outcome.control_observation.is_json
            else frozenset()
        )

        if outcome.reproduced_effect:
            matched_keys, matched_str_keys = (
                _extract_matched_listing_item(outcome.treatment_observations, target_resource.resource_id)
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

        # Listing omission: owner's listing showed the resource (control_ok=True),
        # while tester received valid 2xx responses that omit the resource.
        # Guard: if tester's listing appears truncated by default pagination (page 1 full or next cursor),
        # absence on page 1 does not prove authorization exclusion.
        if (
            is_listing_channel
            and outcome.control_ok
            and outcome.treatment_observations
            and all(o.is_2xx and not o.is_html for o in outcome.treatment_observations)
            and all(not eff.has_effect for eff in outcome.treatment_effects)
        ):
            if any(_looks_paginated_truncated(o) for o in outcome.treatment_observations):
                return CellMeasurement(
                    cell=cell,
                    actor=actor_name,
                    outcome=CellOutcome.UNAVAILABLE,
                    statuses=outcome.treatment_statuses,
                    detail="LISTING_OMITTED_PAGINATED",
                )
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

        return CellMeasurement(
            cell=cell,
            actor=actor_name,
            outcome=CellOutcome.UNAVAILABLE,
            statuses=outcome.treatment_statuses,
            detail=outcome.reason or outcome.status,
        )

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
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="WRITE_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            )
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=op_key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail="Write denied repeatedly",
            )
            return CellMeasurement(cell, actor_name, CellOutcome.WITHHELD, anchor=anchor, statuses=outcome.treatment_statuses, detail="WRITE_DENIED")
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
            return CellMeasurement(
                cell,
                actor_name,
                CellOutcome.SHOWN,
                statuses=outcome.treatment_statuses,
                detail="DELETE_REPRODUCED",
                evidence_tags=outcome.evidence_tags,
            )
        if outcome.reproduced_denial:
            anchor = Anchor(
                kind="SERVER_REFUSAL",
                source=ScopeEvidenceSource.SERVER_REFUSAL,
                operation=op_key,
                actor=actor_name,
                statuses=outcome.treatment_statuses,
                detail="Delete denied repeatedly",
            )
            return CellMeasurement(cell, actor_name, CellOutcome.WITHHELD, anchor=anchor, statuses=outcome.treatment_statuses, detail="DELETE_DENIED")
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
                key=lambda kv: (0 if kv[0].lower() in _PREFERRED_EDIT_TEXT_FIELDS else 1),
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
