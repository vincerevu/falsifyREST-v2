"""The delete experiment: a tester deletes a fresh fixture it should not be able to delete."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.experiment_core import ExperimentCore
from falsifyrest.engine.experiment_support import (
    ExperimentOutcome,
    owner_copy,
    should_check_collection_after_delete,
    summarize_trials,
    with_instances,
)
from falsifyrest.engine.observer import EffectResult
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe


class DeleteExperiments(ExperimentCore):
    """The delete experiment: a tester deletes a fresh fixture it should not be able to delete."""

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
                and should_check_collection_after_delete(del_ctrl, before_ctrl, after_ctrl)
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
        treated: list[tuple[str, Any]] = []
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
                treated.append((fx.resource.item_path, owner_copy(before, fx.resource.body)))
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
                    and should_check_collection_after_delete(del_obs, before, after)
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
        return with_instances(summarize_trials(del_ctrl, t_obs, t_effects), treated, owner)
