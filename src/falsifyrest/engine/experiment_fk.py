"""Foreign-key injection experiments on create and update."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.experiment_actions import ActionExperiments
from falsifyrest.engine.experiment_support import (
    ExperimentOutcome,
    extract_field_id,
)
from falsifyrest.engine.observer import EffectResult
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, is_soft_error_obs


class ForeignKeyExperiments(ActionExperiments):
    """Foreign-key injection experiments on create and update."""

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
                val = extract_field_id(obs.body_json, field_name)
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
                persisted = extract_field_id(fx.resource.body, fk_field)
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
                before_val = extract_field_id(fx.resource.body, fk_field)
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
                after_val = extract_field_id(mut_obs.body_json, fk_field)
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
