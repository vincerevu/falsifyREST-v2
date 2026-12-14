"""Shared state of an experiment runner and the read and write experiments."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.experiment_support import (
    ExperimentOutcome,
    adapt_changes_to_before,
    summarize_trials,
)
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver, EffectResult
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.substrate.budget import BudgetExhaustedError
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, Resource


class ExperimentCore:
    """Shared state of an experiment runner and the read and write experiments."""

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
        extra_query: dict[str, Any] | None = None,
    ) -> ExperimentOutcome:
        """Execute a controlled READ experiment: owner positive control + repeated tester reads.

        ``extra_query`` is laid over whichever query applies (explicit or carried), for both actors.
        """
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
        if extra_query:
            owner_query = {**owner_query, **extra_query}
            tester_query = {**tester_query, **extra_query}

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
                    control_fingerprint=ctrl_effect.fingerprint,
                )
            )

        return summarize_trials(ctrl_obs, t_obs, t_effects)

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
                effective_changes = adapt_changes_to_before(changes, before_ctrl.body_json)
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
        return summarize_trials(mut_ctrl, t_obs, t_effects)
