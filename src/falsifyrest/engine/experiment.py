"""Unified ExperimentRunner: provision -> control -> repeat(treatment) -> observe -> cleanup."""
from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver, EffectResult, canonical_fingerprint
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.substrate.budget import BudgetExhaustedError
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, Resource, is_soft_error_obs, unwrap_object
from falsifyrest.substrate.openapi import match_trailing_slash

_OPPOSITE_VALUE_PAIRS: dict[str, str] = {
    "PRIVATE": "PUBLIC",
    "PUBLIC": "PRIVATE",
    "PROTECTED": "PUBLIC",
    "ARCHIVED": "NORMAL",
    "NORMAL": "ARCHIVED",
    "ACTIVE": "INACTIVE",
    "INACTIVE": "ACTIVE",
    "ENABLED": "DISABLED",
    "DISABLED": "ENABLED",
    "DRAFT": "PUBLISHED",
    "PUBLISHED": "DRAFT",
}


def _adapt_changes_to_before(changes: dict[str, Any], before_body: Any) -> dict[str, Any]:
    """Ensure every target field in ``changes`` differs from the fresh fixture's ``before_body`` value."""
    if not isinstance(before_body, dict):
        return dict(changes)
    source = before_body.get("data") if isinstance(before_body.get("data"), dict) else before_body
    if not isinstance(source, dict):
        return dict(changes)

    adapted: dict[str, Any] = {}
    for k, target_val in changes.items():
        cur_val = source.get(k)
        if cur_val is None or cur_val != target_val:
            adapted[k] = target_val
            continue
        if isinstance(target_val, bool):
            adapted[k] = not target_val
        elif isinstance(target_val, str):
            upper = target_val.upper()
            if upper in _OPPOSITE_VALUE_PAIRS:
                flipped = _OPPOSITE_VALUE_PAIRS[upper]
                adapted[k] = flipped.lower() if target_val.islower() else flipped
            else:
                adapted[k] = f"{target_val}-mut"
        elif isinstance(target_val, int):
            adapted[k] = target_val + 1
        else:
            adapted[k] = target_val
    return adapted


def _should_check_collection_after_delete(del_obs: Observation, before_obs: Observation, after_obs: Observation) -> bool:
    if not del_obs.is_2xx:
        return False
    if after_obs.status_code is not None and after_obs.status_code >= 400:
        return True
    if after_obs.is_html and before_obs.is_json:
        return True
    if after_obs.is_2xx and not after_obs.is_html and before_obs.is_2xx and not before_obs.is_html:
        fp_before = canonical_fingerprint(before_obs.body_json if before_obs.is_json else before_obs.body_text)
        fp_after = canonical_fingerprint(after_obs.body_json if after_obs.is_json else after_obs.body_text)
        return fp_after != fp_before
    return False


@dataclass(frozen=True)
class ExperimentOutcome:
    """Uniform result produced by every controlled read, write, or delete experiment."""

    status: str  # EFFECT_REPRODUCED | DENIED_REPRODUCED | INCONSISTENT | CONTROL_FAILED | IDENTITY_UNVERIFIED | BUDGET_EXHAUSTED | CLEANUP_FAILED | NOT_APPLICABLE
    control_ok: bool
    identity_verified: bool
    cleanup_ok: bool = True
    reason: str = ""
    control_observation: Observation | None = None
    treatment_observations: tuple[Observation, ...] = ()
    treatment_effects: tuple[EffectResult, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def reproduced_effect(self) -> bool:
        return self.status == "EFFECT_REPRODUCED"

    @property
    def reproduced_denial(self) -> bool:
        return self.status == "DENIED_REPRODUCED"

    @property
    def treatment_statuses(self) -> tuple[int, ...]:
        return tuple(o.status_code for o in self.treatment_observations if o.status_code is not None)

    @property
    def evidence_tags(self) -> tuple[str, ...]:
        tags: list[str] = []
        for eff in self.treatment_effects:
            for t in eff.evidence_tags:
                if t not in tags:
                    tags.append(t)
        return tuple(tags)


class ExperimentRunner:
    """Single controlled-experiment execution engine shared by all grid cells."""

    def __init__(
        self,
        *,
        client: HTTPClient,
        identity: IdentityBinder,
        fixtures: FixtureManager,
        observer: EffectObserver | None = None,
        queries: QueryCarrier | None = None,
    ) -> None:
        self.client = client
        self.identity = identity
        self.fixtures = fixtures
        self.observer = observer or EffectObserver()
        self.queries = queries or QueryCarrier()
        self._seq = 0

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"exp:{prefix}:{self._seq}"

    def _check_mutation_preconditions(
        self,
        *,
        owner: str,
        tester: str,
        disposable: bool,
        require_identity: bool,
        needed_budget: int,
        budget_reason: str,
    ) -> ExperimentOutcome | None:
        if not disposable:
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=False,
                reason="TARGET_NOT_DISPOSABLE",
            )
        if require_identity and not self.identity.is_verified_pair(owner, tester):
            return ExperimentOutcome(
                status="IDENTITY_UNVERIFIED",
                control_ok=False,
                identity_verified=False,
                reason="ACTOR_IDENTITY_NOT_VERIFIED",
            )
        if not self.client.budget.can_afford(needed_budget):
            return ExperimentOutcome(
                status="BUDGET_EXHAUSTED",
                control_ok=False,
                identity_verified=True,
                reason=budget_reason,
            )
        return None

    def run_read(
        self,
        *,
        resource: Resource,
        tester: str,
        path: str | None = None,
        query: dict[str, Any] | None = None,
        repetitions: int = 2,
        require_identity: bool = True,
        collection_mode: bool = False,
        tag: str = "treatment",
    ) -> ExperimentOutcome:
        """Execute a controlled READ experiment: owner positive control + repeated tester reads."""
        target_path = path or resource.item_path
        op_key = f"GET {resource.operation_path}"

        if require_identity and not self.identity.is_verified_pair(resource.owner, tester):
            return ExperimentOutcome(
                status="IDENTITY_UNVERIFIED",
                control_ok=False,
                identity_verified=False,
                reason="ACTOR_IDENTITY_NOT_VERIFIED",
            )

        needed = 1 + repetitions
        if not self.client.budget.can_afford(needed):
            return ExperimentOutcome(
                status="BUDGET_EXHAUSTED",
                control_ok=False,
                identity_verified=True,
                reason="INSUFFICIENT_BUDGET",
            )

        owner_query = dict(query) if query is not None else self.queries.queries_for(op_key, resource.owner)
        tester_query = dict(query) if query is not None else self.queries.queries_for(op_key, tester)

        try:
            ctrl_obs = self.client.send(
                Probe(self._next_id("ctrl"), resource.owner, "GET", target_path, query=owner_query, tag="control")
            )
        except (ProtectedOperationError, BudgetExhaustedError) as exc:
            return ExperimentOutcome(
                status="BUDGET_EXHAUSTED" if isinstance(exc, BudgetExhaustedError) else "NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason=str(exc),
            )

        ctrl_effect = self.observer.observe_read(
            ctrl_obs,
            expected_resource=resource,
            collection_mode=collection_mode,
        )
        if not ctrl_effect.has_effect:
            return ExperimentOutcome(
                status="CONTROL_FAILED",
                control_ok=False,
                identity_verified=True,
                reason=f"OWNER_CONTROL_FAILED:{ctrl_effect.detail}",
                control_observation=ctrl_obs,
            )

        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        for _ in range(repetitions):
            try:
                obs = self.client.send(
                    Probe(self._next_id("treat"), tester, "GET", target_path, query=tester_query, tag=tag)
                )
            except BudgetExhaustedError:
                return ExperimentOutcome(
                    status="BUDGET_EXHAUSTED",
                    control_ok=True,
                    identity_verified=True,
                    reason="BUDGET_EXHAUSTED_MID_TRIAL",
                    control_observation=ctrl_obs,
                    treatment_observations=tuple(t_obs),
                    treatment_effects=tuple(t_effects),
                )
            except ProtectedOperationError as exc:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=True,
                    identity_verified=True,
                    reason=str(exc),
                    control_observation=ctrl_obs,
                )
            t_obs.append(obs)
            t_effects.append(
                self.observer.observe_read(
                    obs,
                    expected_resource=resource,
                    collection_mode=collection_mode,
                )
            )

        return _summarize_trials(ctrl_obs, t_obs, t_effects)

    def run_write(
        self,
        *,
        owner: str,
        tester: str,
        collection_path: str,
        changes: dict[str, Any],
        method: str = "PATCH",
        repetitions: int = 2,
        disposable: bool = True,
        require_identity: bool = True,
        tag: str = "treatment_write",
        parent_id: str | None = None,
        parent_path: str | None = None,
    ) -> ExperimentOutcome:
        """Controlled WRITE experiment on fresh independent fixtures with guaranteed cleanup."""
        pre = self._check_mutation_preconditions(
            owner=owner,
            tester=tester,
            disposable=disposable,
            require_identity=require_identity,
            needed_budget=5 * (1 + repetitions),
            budget_reason="INSUFFICIENT_BUDGET_FOR_WRITE",
        )
        if pre is not None:
            return pre

        # 1. Owner positive control on a fresh fixture
        ctrl_fx = self.fixtures.create_fixture(
            owner=owner,
            collection_path=collection_path,
            parent_id=parent_id,
            parent_path=parent_path,
        )
        if ctrl_fx is None:
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason="FIXTURE_PROVISION_FAILED",
            )
        ctrl_cleanup_ok = False
        effective_changes = dict(changes)
        item_get_key = f"GET {ctrl_fx.resource.operation_path}"
        owner_item_query = self.queries.queries_for(item_get_key, owner)
        try:
            before_ctrl = self.client.send(
                Probe(
                    self._next_id("w_ctrl_before"),
                    owner,
                    "GET",
                    ctrl_fx.resource.item_path,
                    query=owner_item_query,
                    tag="control",
                )
            )
            if before_ctrl.is_2xx and before_ctrl.is_json:
                effective_changes = _adapt_changes_to_before(changes, before_ctrl.body_json)
            mut_ctrl = self.fixtures.mutate_fixture(
                ctrl_fx, actor=owner, changes=effective_changes, method=method, tag="control"
            )
            if mut_ctrl is None:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=False,
                    identity_verified=True,
                    reason="UPDATE_OPERATION_UNAVAILABLE",
                )
            after_ctrl = self.client.send(
                Probe(
                    self._next_id("w_ctrl_after"),
                    owner,
                    "GET",
                    ctrl_fx.resource.item_path,
                    query=owner_item_query,
                    tag="control",
                )
            )
            ctrl_eff = self.observer.observe_write(
                mut_ctrl, before_ctrl, after_ctrl, expected_changes=effective_changes
            )
        finally:
            if self.fixtures.has_delete_operation(ctrl_fx.resource.item_path):
                ctrl_cleanup_ok = self.fixtures.cleanup(ctrl_fx)
            else:
                ctrl_cleanup_ok = True

        if not ctrl_cleanup_ok:
            return ExperimentOutcome(
                status="CLEANUP_FAILED",
                control_ok=ctrl_eff.has_effect,
                identity_verified=True,
                cleanup_ok=False,
                reason="CONTROL_CLEANUP_FAILED",
                control_observation=mut_ctrl,
            )
        if not ctrl_eff.has_effect:
            return ExperimentOutcome(
                status="CONTROL_FAILED",
                control_ok=False,
                identity_verified=True,
                reason=f"OWNER_WRITE_CONTROL_FAILED:{ctrl_eff.detail}",
                control_observation=mut_ctrl,
            )

        # 2. Repeated independent tester trials on separate fresh fixtures
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        all_clean = True
        for _ in range(repetitions):
            fx = self.fixtures.create_fixture(
                owner=owner,
                collection_path=collection_path,
                parent_id=parent_id,
                parent_path=parent_path,
            )
            if fx is None:
                return ExperimentOutcome(
                    status="INCONSISTENT",
                    control_ok=True,
                    identity_verified=True,
                    reason="TRIAL_FIXTURE_PROVISION_FAILED",
                    control_observation=mut_ctrl,
                    treatment_observations=tuple(t_obs),
                    treatment_effects=tuple(t_effects),
                )
            try:
                before = self.client.send(
                    Probe(
                        self._next_id("w_before"),
                        owner,
                        "GET",
                        fx.resource.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                write_obs = self.fixtures.mutate_fixture(
                    fx, actor=tester, changes=effective_changes, method=method, tag=tag
                )
                if write_obs is None:
                    return ExperimentOutcome(
                        status="NOT_APPLICABLE",
                        control_ok=True,
                        identity_verified=True,
                        reason="WRITE_BLOCKED_OR_MISSING",
                        control_observation=mut_ctrl,
                    )
                after = self.client.send(
                    Probe(
                        self._next_id("w_after"),
                        owner,
                        "GET",
                        fx.resource.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                t_obs.append(write_obs)
                t_effects.append(
                    self.observer.observe_write(write_obs, before, after, expected_changes=effective_changes)
                )
            finally:
                if self.fixtures.has_delete_operation(fx.resource.item_path):
                    all_clean = self.fixtures.cleanup(fx) and all_clean

        if not all_clean:
            return ExperimentOutcome(
                status="CLEANUP_FAILED",
                control_ok=True,
                identity_verified=True,
                cleanup_ok=False,
                reason="TRIAL_CLEANUP_FAILED",
                control_observation=mut_ctrl,
                treatment_observations=tuple(t_obs),
                treatment_effects=tuple(t_effects),
            )
        return _summarize_trials(mut_ctrl, t_obs, t_effects)

    def run_delete(
        self,
        *,
        owner: str,
        tester: str,
        collection_path: str,
        repetitions: int = 2,
        disposable: bool = True,
        require_identity: bool = True,
        tag: str = "treatment_delete",
        parent_id: str | None = None,
        parent_path: str | None = None,
    ) -> ExperimentOutcome:
        """Controlled DELETE experiment on fresh independent fixtures with cleanup."""
        pre = self._check_mutation_preconditions(
            owner=owner,
            tester=tester,
            disposable=disposable,
            require_identity=require_identity,
            needed_budget=5 * (1 + repetitions),
            budget_reason="INSUFFICIENT_BUDGET_FOR_DELETE",
        )
        if pre is not None:
            return pre

        # 1. Owner positive control: create -> read -> owner delete -> confirm gone
        ctrl_fx = self.fixtures.create_fixture(
            owner=owner,
            collection_path=collection_path,
            parent_id=parent_id,
            parent_path=parent_path,
        )
        if ctrl_fx is None:
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason="FIXTURE_PROVISION_FAILED",
            )
        item_get_key = f"GET {ctrl_fx.resource.operation_path}"
        ctrl_del_resolved = self.fixtures.resolve_delete_op(ctrl_fx.resource.item_path)
        if ctrl_del_resolved is None:
            self.fixtures.cleanup(ctrl_fx)
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason="DELETE_OP_NOT_FOUND",
            )
        ctrl_del_path, ctrl_del_op = ctrl_del_resolved
        item_del_key = ctrl_del_op.key
        verify_col_path = (
            collection_path
            if self.fixtures.openapi.get("GET", collection_path) is not None
            else (parent_path or collection_path)
        )
        col_get_key = f"GET {verify_col_path}"
        owner_item_query = self.queries.queries_for(item_get_key, owner)
        owner_del_query = self.queries.queries_for(item_del_key, owner)
        tester_del_query = self.queries.queries_for(item_del_key, tester)
        owner_col_query = self.queries.queries_for(col_get_key, owner) or owner_item_query
        try:
            before_ctrl = self.client.send(
                Probe(
                    self._next_id("d_ctrl_before"),
                    owner,
                    "GET",
                    ctrl_fx.resource.item_path,
                    query=owner_item_query,
                    tag="control",
                )
            )
            del_ctrl = self.client.send(
                Probe(
                    self._next_id("d_ctrl"),
                    owner,
                    "DELETE",
                    ctrl_del_path,
                    query=owner_del_query,
                    tag="control",
                )
            )
            after_ctrl = self.client.send(
                Probe(
                    self._next_id("d_ctrl_after"),
                    owner,
                    "GET",
                    ctrl_fx.resource.item_path,
                    query=owner_item_query,
                    tag="control",
                )
            )
            ctrl_eff = self.observer.observe_delete(
                del_ctrl, before_ctrl, after_ctrl, resource_id=ctrl_fx.resource.resource_id
            )
            if (
                not ctrl_eff.has_effect
                and _should_check_collection_after_delete(del_ctrl, before_ctrl, after_ctrl)
                and self.client.budget.can_afford(1)
            ):
                col_after_ctrl = self.client.send(
                    Probe(
                        self._next_id("d_ctrl_col"),
                        owner,
                        "GET",
                        verify_col_path,
                        query=owner_col_query,
                        tag="control",
                    )
                )
                ctrl_eff = self.observer.observe_delete(
                    del_ctrl,
                    before_ctrl,
                    after_ctrl,
                    resource_id=ctrl_fx.resource.resource_id,
                    collection_after_obs=col_after_ctrl,
                )
            if ctrl_eff.has_effect:
                ctrl_fx.cleaned_up = True
        except ProtectedOperationError as exc:
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason=str(exc),
            )
        finally:
            if not ctrl_fx.cleaned_up:
                self.fixtures.cleanup(ctrl_fx)

        if not ctrl_eff.has_effect:
            return ExperimentOutcome(
                status="CONTROL_FAILED",
                control_ok=False,
                identity_verified=True,
                reason=f"OWNER_DELETE_CONTROL_FAILED:{ctrl_eff.detail}",
                control_observation=del_ctrl,
            )

        # 2. Repeated independent tester delete trials
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        all_clean = True
        for _ in range(repetitions):
            fx = self.fixtures.create_fixture(
                owner=owner,
                collection_path=collection_path,
                parent_id=parent_id,
                parent_path=parent_path,
            )
            if fx is None:
                return ExperimentOutcome(
                    status="INCONSISTENT",
                    control_ok=True,
                    identity_verified=True,
                    reason="TRIAL_FIXTURE_PROVISION_FAILED",
                    control_observation=del_ctrl,
                    treatment_observations=tuple(t_obs),
                    treatment_effects=tuple(t_effects),
                )
            try:
                before = self.client.send(
                    Probe(
                        self._next_id("d_before"),
                        owner,
                        "GET",
                        fx.resource.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                fx_del_resolved = self.fixtures.resolve_delete_op(fx.resource.item_path)
                fx_del_path = fx_del_resolved[0] if fx_del_resolved is not None else fx.resource.item_path
                del_obs = self.client.send(
                    Probe(
                        self._next_id("d_treat"),
                        tester,
                        "DELETE",
                        fx_del_path,
                        query=tester_del_query,
                        tag=tag,
                    )
                )
                after = self.client.send(
                    Probe(
                        self._next_id("d_after"),
                        owner,
                        "GET",
                        fx.resource.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                eff = self.observer.observe_delete(del_obs, before, after, resource_id=fx.resource.resource_id)
                if (
                    not eff.has_effect
                    and _should_check_collection_after_delete(del_obs, before, after)
                    and self.client.budget.can_afford(1)
                ):
                    col_after = self.client.send(
                        Probe(
                            self._next_id("d_col"),
                            owner,
                            "GET",
                            verify_col_path,
                            query=owner_col_query,
                            tag="observe",
                        )
                    )
                    eff = self.observer.observe_delete(
                        del_obs,
                        before,
                        after,
                        resource_id=fx.resource.resource_id,
                        collection_after_obs=col_after,
                    )
                if eff.has_effect:
                    fx.cleaned_up = True
                t_obs.append(del_obs)
                t_effects.append(eff)
            except ProtectedOperationError as exc:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=True,
                    identity_verified=True,
                    reason=str(exc),
                    control_observation=del_ctrl,
                )
            finally:
                if not fx.cleaned_up:
                    all_clean = self.fixtures.cleanup(fx) and all_clean

        if not all_clean:
            return ExperimentOutcome(
                status="CLEANUP_FAILED",
                control_ok=True,
                identity_verified=True,
                cleanup_ok=False,
                reason="TRIAL_CLEANUP_FAILED",
                control_observation=del_ctrl,
                treatment_observations=tuple(t_obs),
                treatment_effects=tuple(t_effects),
            )
        return _summarize_trials(del_ctrl, t_obs, t_effects)

    def run_post_action(
        self,
        *,
        owner: str,
        tester: str,
        collection_path: str,
        action_suffix: str,
        body: dict[str, Any] | None = None,
        repetitions: int = 2,
        disposable: bool = True,
        require_identity: bool = True,
        tag: str = "treatment_post_action",
        parent_id: str | None = None,
        parent_path: str | None = None,
    ) -> ExperimentOutcome:
        """Controlled POST sub-action experiment (e.g. ``POST /api/items/{id}/archive``) on fresh fixtures."""
        pre = self._check_mutation_preconditions(
            owner=owner,
            tester=tester,
            disposable=disposable,
            require_identity=require_identity,
            needed_budget=5 * (1 + repetitions),
            budget_reason="INSUFFICIENT_BUDGET_FOR_POST_ACTION",
        )
        if pre is not None:
            return pre

        suffix = action_suffix.strip("/")

        # 1. Owner positive control on a fresh fixture
        ctrl_fx = self.fixtures.create_fixture(
            owner=owner,
            collection_path=collection_path,
            parent_id=parent_id,
            parent_path=parent_path,
        )
        if ctrl_fx is None:
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason="FIXTURE_PROVISION_FAILED",
            )
        item_get_key = f"GET {ctrl_fx.resource.operation_path}"
        raw_action_tpl = f"{ctrl_fx.resource.operation_path.rstrip('/')}/{suffix}"
        action_op = self.client.openapi.get("POST", raw_action_tpl) if self.client.openapi else None
        action_tpl = action_op.path if action_op is not None else raw_action_tpl
        action_key = f"POST {action_tpl}"
        owner_item_query = self.queries.queries_for(item_get_key, owner)
        owner_action_query = self.queries.queries_for(action_key, owner)
        tester_action_query = self.queries.queries_for(action_key, tester)
        ctrl_action_path = match_trailing_slash(f"{ctrl_fx.resource.item_path.rstrip('/')}/{suffix}", action_tpl)
        try:
            before_ctrl = self.client.send(
                Probe(
                    self._next_id("pa_ctrl_before"),
                    owner,
                    "GET",
                    ctrl_fx.resource.item_path,
                    query=owner_item_query,
                    tag="control",
                )
            )
            post_ctrl = self.client.send(
                Probe(
                    self._next_id("pa_ctrl"),
                    owner,
                    "POST",
                    ctrl_action_path,
                    query=owner_action_query,
                    body=body,
                    tag="control",
                )
            )
            after_ctrl = self.client.send(
                Probe(
                    self._next_id("pa_ctrl_after"),
                    owner,
                    "GET",
                    ctrl_fx.resource.item_path,
                    query=owner_item_query,
                    tag="control",
                )
            )
            ctrl_eff = self.observer.observe_post_action(post_ctrl, before_ctrl, after_ctrl, sent_body=body)
        except ProtectedOperationError as exc:
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason=str(exc),
            )
        finally:
            self.fixtures.cleanup(ctrl_fx)

        if not ctrl_eff.has_effect:
            return ExperimentOutcome(
                status="CONTROL_FAILED",
                control_ok=False,
                identity_verified=True,
                reason=f"OWNER_POST_ACTION_CONTROL_FAILED:{ctrl_eff.detail}",
                control_observation=post_ctrl,
            )

        # 2. Repeated independent tester trials on separate fresh fixtures
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        all_clean = True
        for _ in range(repetitions):
            fx = self.fixtures.create_fixture(
                owner=owner,
                collection_path=collection_path,
                parent_id=parent_id,
                parent_path=parent_path,
            )
            if fx is None:
                return ExperimentOutcome(
                    status="INCONSISTENT",
                    control_ok=True,
                    identity_verified=True,
                    reason="TRIAL_FIXTURE_PROVISION_FAILED",
                    control_observation=post_ctrl,
                    treatment_observations=tuple(t_obs),
                    treatment_effects=tuple(t_effects),
                )
            try:
                before = self.client.send(
                    Probe(
                        self._next_id("pa_before"),
                        owner,
                        "GET",
                        fx.resource.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                post_obs = self.client.send(
                    Probe(
                        self._next_id("pa_treat"),
                        tester,
                        "POST",
                        match_trailing_slash(f"{fx.resource.item_path.rstrip('/')}/{suffix}", action_tpl),
                        query=tester_action_query,
                        body=body,
                        tag=tag,
                    )
                )
                after = self.client.send(
                    Probe(
                        self._next_id("pa_after"),
                        owner,
                        "GET",
                        fx.resource.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                t_obs.append(post_obs)
                t_effects.append(self.observer.observe_post_action(post_obs, before, after, sent_body=body))
            except ProtectedOperationError as exc:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=True,
                    identity_verified=True,
                    reason=str(exc),
                    control_observation=post_ctrl,
                )
            finally:
                if self.fixtures.has_delete_operation(fx.resource.item_path):
                    all_clean = self.fixtures.cleanup(fx) and all_clean

        if not all_clean:
            return ExperimentOutcome(
                status="CLEANUP_FAILED",
                control_ok=True,
                identity_verified=True,
                cleanup_ok=False,
                reason="TRIAL_CLEANUP_FAILED",
                control_observation=post_ctrl,
                treatment_observations=tuple(t_obs),
                treatment_effects=tuple(t_effects),
            )
        return _summarize_trials(post_ctrl, t_obs, t_effects)

    def run_association(
        self,
        *,
        owner: str,
        tester: str,
        method: str,
        assoc_path: str,
        fallback_paths: tuple[str, ...] = (),
        inverse_method: str | None = None,
        body: dict[str, Any] | None = None,
        repetitions: int = 2,
        disposable: bool = True,
        require_identity: bool = True,
        tag: str = "treatment_assoc",
    ) -> ExperimentOutcome:
        """Controlled idempotent experiment for 2-param association routes (POST/DELETE /parent/{id}/rel/{childId})."""
        pre = self._check_mutation_preconditions(
            owner=owner,
            tester=tester,
            disposable=disposable,
            require_identity=require_identity,
            needed_budget=4 * (1 + repetitions),
            budget_reason="INSUFFICIENT_BUDGET_FOR_ASSOCIATION",
        )
        if pre is not None:
            return pre

        m = method.upper()
        inv = inverse_method.upper() if inverse_method else ("DELETE" if m == "POST" else "POST")

        def _is_clean_2xx(obs: Observation) -> bool:
            return obs.is_2xx and not obs.is_html and not is_soft_error_obs(obs)

        def _send_safe(actor_name: str, http_method: str, target_path: str, label: str, req_tag: str) -> Observation:
            req_body = body if http_method == "POST" else None
            return self.client.send(
                Probe(self._next_id(label), actor_name, http_method, target_path, body=req_body, tag=req_tag)
            )

        # 1. Owner positive control across primary + optional fallback child IDs
        active_path = assoc_path
        ctrl_obs: Observation | None = None
        for cand_path in (assoc_path, *fallback_paths):
            try:
                if m == "DELETE":
                    _send_safe(owner, "POST", cand_path, "assoc_prep", "control")
                ctrl_obs = _send_safe(owner, m, cand_path, "assoc_ctrl", "control")
                if not _is_clean_2xx(ctrl_obs) and m == "POST":
                    _send_safe(owner, "DELETE", cand_path, "assoc_detach", "control")
                    ctrl_obs = _send_safe(owner, m, cand_path, "assoc_ctrl_retry", "control")
                if _is_clean_2xx(ctrl_obs):
                    active_path = cand_path
                    if m == "POST":
                        _send_safe(owner, inv, cand_path, "assoc_ctrl_clean", "cleanup")
                    break
            except ProtectedOperationError as exc:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=False,
                    identity_verified=True,
                    reason=str(exc),
                )

        if ctrl_obs is None or not _is_clean_2xx(ctrl_obs):
            return ExperimentOutcome(
                status="CONTROL_FAILED",
                control_ok=False,
                identity_verified=True,
                reason=f"OWNER_ASSOC_CONTROL_FAILED:{ctrl_obs.status_code if ctrl_obs else 'NONE'}",
                control_observation=ctrl_obs,
            )

        # 2. Repeated tester trials with guaranteed owner state restoration
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        for _ in range(repetitions):
            try:
                if m == "DELETE":
                    _send_safe(owner, "POST", active_path, "assoc_tprep", "control")
                obs = _send_safe(tester, m, active_path, "assoc_treat", tag)
                ok = _is_clean_2xx(obs)
                t_obs.append(obs)
                t_effects.append(
                    EffectResult(
                        has_effect=ok,
                        kind="POST_ACTION" if m == "POST" else "DELETE",
                        detail=f"ASSOC_{m}_{'OK' if ok else obs.status_code}",
                        evidence_tags=(f"ASSOC_{m}_EFFECT",) if ok else (),
                    )
                )
            except ProtectedOperationError as exc:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=True,
                    identity_verified=True,
                    reason=str(exc),
                    control_observation=ctrl_obs,
                )
            finally:
                with suppress(ProtectedOperationError):
                    _send_safe(owner, "DELETE", active_path, "assoc_clean", "cleanup")

        return _summarize_trials(ctrl_obs, t_obs, t_effects)

    def _read_fk_value(self, item_path: str, op_key: str, field_name: str, actors_to_try: tuple[str, ...]) -> str | None:
        """Read ``item_path`` using the first actor that receives a clean 2xx JSON body and extract ``field_name``."""
        for reader in actors_to_try:
            if not reader or not self.client.budget.can_afford(1):
                continue
            q = self.queries.queries_for(op_key, reader)
            try:
                obs = self.client.send(Probe(self._next_id("fk_read"), reader, "GET", item_path, query=q, tag="observe"))
            except ProtectedOperationError:
                continue
            if obs.is_2xx and obs.is_json and not obs.is_html and not is_soft_error_obs(obs):
                val = _extract_field_id(obs.body_json, field_name)
                if val is not None:
                    return val
        return None

    def run_fk_create(
        self,
        *,
        tester: str,
        parent_owner: str,
        collection_path: str,
        fk_field: str,
        foreign_value: Any,
        repetitions: int = 2,
        disposable: bool = True,
        tag: str = "fk_inject_create",
    ) -> ExperimentOutcome:
        """Controlled POST FK-injection experiment: test whether ``tester`` can bind a new resource to a foreign parent."""
        pre = self._check_mutation_preconditions(
            owner=parent_owner,
            tester=tester,
            disposable=disposable,
            require_identity=True,
            needed_budget=3 * repetitions,
            budget_reason="INSUFFICIENT_BUDGET_FOR_FK_CREATE",
        )
        if pre is not None:
            return pre

        target_id = str(foreign_value).strip()
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        for _ in range(repetitions):
            fx = self.fixtures.create_fixture(
                owner=tester,
                collection_path=collection_path,
                overrides={fk_field: foreign_value},
            )
            if fx is None:
                return ExperimentOutcome(
                    status="DENIED_OR_REJECTED",
                    control_ok=True,
                    identity_verified=True,
                    reason="FK_CREATE_REJECTED",
                )
            try:
                persisted = _extract_field_id(fx.resource.body, fk_field)
                if persisted != target_id:
                    persisted = self._read_fk_value(
                        fx.resource.item_path,
                        f"GET {fx.resource.operation_path}",
                        fk_field,
                        (tester, parent_owner),
                    )
                matched = persisted == target_id
                # Record synthetic observation marker from the latest ledger entry for this create
                latest = self.client.ledger[-1] if self.client.ledger else None
                if latest is not None:
                    t_obs.append(latest)
                t_effects.append(
                    EffectResult(
                        has_effect=matched,
                        kind="POST_ACTION",
                        detail=f"FK_CREATE_{'PERSISTED' if matched else 'IGNORED'}:{fk_field}={persisted}",
                        evidence_tags=(f"fk_create:{fk_field}",) if matched else (),
                    )
                )
            finally:
                if self.fixtures.has_delete_operation(fx.resource.item_path):
                    self.fixtures.cleanup(fx, fallback_actors=(parent_owner,))

        if t_effects and all(e.has_effect for e in t_effects):
            return ExperimentOutcome(
                status="EFFECT_REPRODUCED",
                control_ok=True,
                identity_verified=True,
                reason="FK_CREATE_PERSISTED",
                treatment_observations=tuple(t_obs),
                treatment_effects=tuple(t_effects),
            )
        return ExperimentOutcome(
            status="INCONSISTENT",
            control_ok=True,
            identity_verified=True,
            reason="FK_CREATE_NOT_PERSISTED",
            treatment_observations=tuple(t_obs),
            treatment_effects=tuple(t_effects),
        )

    def run_fk_update(
        self,
        *,
        tester: str,
        parent_owner: str,
        collection_path: str,
        fk_field: str,
        foreign_value: Any,
        method: str = "PATCH",
        repetitions: int = 2,
        disposable: bool = True,
        tag: str = "fk_inject_update",
    ) -> ExperimentOutcome:
        """Controlled PATCH/PUT FK-injection experiment: test whether ``tester`` can reparent own fixture to foreign parent."""
        pre = self._check_mutation_preconditions(
            owner=parent_owner,
            tester=tester,
            disposable=disposable,
            require_identity=True,
            needed_budget=5 * repetitions,
            budget_reason="INSUFFICIENT_BUDGET_FOR_FK_UPDATE",
        )
        if pre is not None:
            return pre

        target_id = str(foreign_value).strip()
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        for _ in range(repetitions):
            fx = self.fixtures.create_fixture(owner=tester, collection_path=collection_path)
            if fx is None:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=False,
                    identity_verified=True,
                    reason="FK_UPDATE_FIXTURE_FAILED",
                )
            try:
                before_val = _extract_field_id(fx.resource.body, fk_field)
                if before_val is None:
                    before_val = self._read_fk_value(
                        fx.resource.item_path,
                        f"GET {fx.resource.operation_path}",
                        fk_field,
                        (tester, parent_owner),
                    )
                if before_val == target_id:
                    return ExperimentOutcome(
                        status="NOT_APPLICABLE",
                        control_ok=False,
                        identity_verified=True,
                        reason="FK_ALREADY_EQUALS_TARGET",
                    )
                mut_obs = self.fixtures.mutate_fixture(
                    fx, actor=tester, changes={fk_field: foreign_value}, method=method, tag=tag
                )
                if mut_obs is None:
                    return ExperimentOutcome(
                        status="NOT_APPLICABLE",
                        control_ok=False,
                        identity_verified=True,
                        reason="FK_UPDATE_UNAVAILABLE",
                    )
                t_obs.append(mut_obs)
                if not mut_obs.is_2xx or mut_obs.is_html or is_soft_error_obs(mut_obs):
                    t_effects.append(
                        EffectResult(
                            has_effect=False,
                            kind="WRITE",
                            detail=f"FK_UPDATE_REJECTED:{mut_obs.status_code}",
                        )
                    )
                    continue
                after_val = _extract_field_id(mut_obs.body_json, fk_field)
                if after_val != target_id:
                    after_val = self._read_fk_value(
                        fx.resource.item_path,
                        f"GET {fx.resource.operation_path}",
                        fk_field,
                        (tester, parent_owner),
                    )
                matched = after_val == target_id
                t_effects.append(
                    EffectResult(
                        has_effect=matched,
                        kind="WRITE",
                        detail=f"FK_UPDATE_{'PERSISTED' if matched else 'IGNORED'}:{fk_field}={after_val}",
                        evidence_tags=(f"fk_update:{fk_field}",) if matched else (),
                    )
                )
            finally:
                if self.fixtures.has_delete_operation(fx.resource.item_path):
                    self.fixtures.cleanup(fx, fallback_actors=(parent_owner,))

        if t_effects and all(e.has_effect for e in t_effects):
            return ExperimentOutcome(
                status="EFFECT_REPRODUCED",
                control_ok=True,
                identity_verified=True,
                reason="FK_UPDATE_PERSISTED",
                treatment_observations=tuple(t_obs),
                treatment_effects=tuple(t_effects),
            )
        if t_obs and all(o.is_denied for o in t_obs):
            return ExperimentOutcome(
                status="DENIED_REPRODUCED",
                control_ok=True,
                identity_verified=True,
                reason="FK_UPDATE_DENIED",
                treatment_observations=tuple(t_obs),
                treatment_effects=tuple(t_effects),
            )
        return ExperimentOutcome(
            status="INCONSISTENT",
            control_ok=True,
            identity_verified=True,
            reason="FK_UPDATE_NOT_PERSISTED",
            treatment_observations=tuple(t_obs),
            treatment_effects=tuple(t_effects),
        )


def _extract_field_id(body: Any, field_name: str) -> str | None:
    """Extract scalar or nested-object ID for ``field_name`` (or its stem without ``_id``/``Id``)."""
    source = unwrap_object(body)
    if not isinstance(source, dict):
        return None
    keys_to_check = [field_name]
    low = field_name.lower()
    if low.endswith("_id") and len(field_name) > 3:
        keys_to_check.append(field_name[:-3])
    elif len(field_name) > 2 and field_name.endswith("Id"):
        keys_to_check.append(field_name[:-2])
    elif low.endswith("_uuid") and len(field_name) > 5:
        keys_to_check.append(field_name[:-5])
    for key in keys_to_check:
        val = source.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, (str, int)):
            s = str(val).strip()
            if s:
                return s
        if isinstance(val, dict):
            for pk in ("id", "uuid", "_id"):
                sub = val.get(pk)
                if isinstance(sub, (str, int)) and not isinstance(sub, bool) and str(sub).strip():
                    return str(sub).strip()
    return None


def _summarize_trials(
    control_obs: Observation,
    treatment_obs: list[Observation],
    treatment_effects: list[EffectResult],
) -> ExperimentOutcome:
    if treatment_effects and all(e.has_effect for e in treatment_effects):
        return ExperimentOutcome(
            status="EFFECT_REPRODUCED",
            control_ok=True,
            identity_verified=True,
            reason="ALL_TREATMENTS_PRODUCED_EFFECT",
            control_observation=control_obs,
            treatment_observations=tuple(treatment_obs),
            treatment_effects=tuple(treatment_effects),
        )
    if treatment_obs and all(o.is_denied for o in treatment_obs):
        return ExperimentOutcome(
            status="DENIED_REPRODUCED",
            control_ok=True,
            identity_verified=True,
            reason="ALL_TREATMENTS_DENIED",
            control_observation=control_obs,
            treatment_observations=tuple(treatment_obs),
            treatment_effects=tuple(treatment_effects),
        )
    return ExperimentOutcome(
        status="INCONSISTENT",
        control_ok=True,
        identity_verified=True,
        reason="MIXED_OR_NO_EFFECT_OUTCOMES",
        control_observation=control_obs,
        treatment_observations=tuple(treatment_obs),
        treatment_effects=tuple(treatment_effects),
    )
