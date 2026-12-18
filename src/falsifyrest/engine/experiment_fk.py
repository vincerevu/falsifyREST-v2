"""Foreign-key injection experiments on create and update."""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.experiment_actions import ActionExperiments
from falsifyrest.engine.experiment_support import (
    ExperimentOutcome,
    extract_field_id,
)
from falsifyrest.engine.fixture_payloads import rejected_fields
from falsifyrest.engine.observer import EffectResult
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, is_soft_error_obs, unwrap_object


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
        fk_path: tuple[str, ...] | None = None,
        target_value: str | None = None,
    ) -> ExperimentOutcome:
        """Controlled POST FK-injection experiment: test whether ``tester`` can bind a new resource to a foreign parent.

        ``fk_path`` (deep targets) places the reference below the top-level key ``fk_path[0]`` (``foreign_value``
        is then that key's whole value) and ``target_value`` is what the created record must hold there."""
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

        target_id = str(foreign_value).strip() if target_value is None else target_value
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        for _ in range(repetitions):
            fx = self.fixtures.create_fixture(
                owner=tester,
                collection_path=collection_path,
                overrides={(fk_path[0] if fk_path else fk_field): foreign_value},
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
                if fk_path:
                    persisted = target_id if self._holds_at(fx, fk_path, target_id, (tester, parent_owner)) else None
                elif persisted != target_id:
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

    def _holds_at(self, fx: Any, path: tuple[str, ...], target: str, readers: tuple[str, ...]) -> bool:
        """The created record holds ``target`` at ``path``, in the create response or a read-back."""
        if reference_at(fx.resource.body, path, target):
            return True
        op_key = f"GET {fx.resource.operation_path}"
        for reader in readers:
            if not reader or not self.client.budget.can_afford(1):
                continue
            try:
                obs = self.client.send(Probe(self._next_id("fk_read"), reader, "GET", fx.resource.item_path,
                                             query=self.queries.queries_for(op_key, reader), tag="observe"))
            except ProtectedOperationError:
                continue
            if obs.is_2xx and obs.is_json and not obs.is_html and not is_soft_error_obs(obs):
                return reference_at(obs.body_json, path, target)
        return False

    def run_reference_create(
        self,
        *,
        owner: str,
        tester: str,
        collection_path: str,
        field: str,
        value: Any,
        repetitions: int = 2,
        disposable: bool = True,
    ) -> ExperimentOutcome:
        """A create whose body field ``field`` binds the new record to ``owner``'s record ``value``.

        The owner's own create with that reference is the control (it must persist the reference); the tester then
        sends the create with the same reference, its other references its own records. EFFECT_REPRODUCED when every
        tester create persisted the reference; DENIED_REPRODUCED when every first attempt was refused (401/403/404,
        or a 400/422 naming ``field``)."""
        pre = self._check_mutation_preconditions(
            owner=owner,
            tester=tester,
            disposable=disposable,
            require_identity=True,
            needed_budget=4 * (1 + repetitions),
            budget_reason="INSUFFICIENT_BUDGET_FOR_REFERENCE_CREATE",
        )
        if pre is not None:
            return pre
        target = str(value[0] if isinstance(value, list) and value else value).strip()
        ctrl_state, ctrl_obs = self._reference_attempt(owner, owner, collection_path, field, value, target)
        if ctrl_state != "PERSISTED":
            return ExperimentOutcome(
                status="NOT_APPLICABLE",
                control_ok=False,
                identity_verified=True,
                reason=f"REFERENCE_CONTROL_{ctrl_state}",
                control_observation=ctrl_obs,
            )
        t_obs: list[Observation] = []
        t_effects: list[EffectResult] = []
        states: list[str] = []
        for _ in range(repetitions):
            if not self.client.budget.can_afford(4):
                break
            state, obs = self._reference_attempt(tester, owner, collection_path, field, value, target)
            states.append(state)
            if obs is not None:
                t_obs.append(obs)
            t_effects.append(
                EffectResult(
                    has_effect=state == "PERSISTED",
                    kind="POST_ACTION",
                    detail=f"REFERENCE_CREATE_{state}:{field}={target}",
                    evidence_tags=(f"reference_create:{field}",) if state == "PERSISTED" else (),
                )
            )
        common = {"control_ok": True, "identity_verified": True, "control_observation": ctrl_obs,
                  "treatment_observations": tuple(t_obs), "treatment_effects": tuple(t_effects)}
        if len(states) == repetitions and all(s == "PERSISTED" for s in states):
            return ExperimentOutcome(status="EFFECT_REPRODUCED", reason="REFERENCE_CREATE_PERSISTED", **common)
        if len(states) == repetitions and all(s == "REFUSED" for s in states):
            return ExperimentOutcome(status="DENIED_REPRODUCED", reason="REFERENCE_CREATE_DENIED", **common)
        return ExperimentOutcome(status="INCONSISTENT", reason="REFERENCE_CREATE_MIXED", **common)

    def _reference_attempt(
        self, actor: str, owner: str, collection_path: str, field: str, value: Any, target: str
    ) -> tuple[str, Observation | None]:
        """One create by ``actor`` with ``field`` set to ``value``: PERSISTED (the new record holds the reference),
        IGNORED (created without it), REFUSED (the first request with the reference denied or rejected for that
        field) or FAILED (no record, for another reason)."""
        mark = len(self.client.ledger)
        fx = self.fixtures.create_fixture(owner=actor, collection_path=collection_path, overrides={field: value})
        sent = [o for o in self.client.ledger[mark:] if o.probe.actor == actor and o.probe.method != "GET"]
        first = sent[0] if sent else None
        if fx is None:
            if first is not None and (
                first.is_denied
                or (
                    first.status_code in (400, 422)
                    and isinstance(first.probe.body, dict)
                    and field in rejected_fields(first.probe.body, first.body_json, first.body_text or "")
                )
            ):
                return "REFUSED", first
            return "FAILED", first
        try:
            persisted = reference_held(fx.resource.body, field, target)
            if not persisted:
                persisted = (
                    self._read_fk_value(
                        fx.resource.item_path, f"GET {fx.resource.operation_path}", field, (actor, owner)
                    )
                    == target
                )
        finally:
            if self.fixtures.has_delete_operation(fx.resource.item_path):
                self.fixtures.cleanup(fx, fallback_actors=(owner,))
        return ("PERSISTED" if persisted else "IGNORED"), (sent[-1] if sent else first)


def reference_held(body: Any, field: str, target: str) -> bool:
    """``body`` holds ``target`` under ``field`` (a scalar, a nested ``{"id": ...}``, or a list of either)."""
    if extract_field_id(body, field) == target:
        return True
    source = unwrap_object(body) or {}
    val = source.get(field)
    if isinstance(val, list):
        for x in val:
            got = x.get("id", x.get("uuid")) if isinstance(x, dict) else x
            if got is not None and not isinstance(got, bool) and str(got).strip() == target:
                return True
    return False


def reference_at(body: Any, path: tuple[str, ...], target: str) -> bool:
    """The record ``body`` holds ``target`` at ``path`` (any element of a list on the way)."""
    source = unwrap_object(body) if isinstance(body, dict) else body
    if len(path) == 1:
        return reference_held(source, path[0], target) or (
            isinstance(source, dict) and str(source.get(path[0], "")).strip() == target
        )
    head, rest = path[0], path[1:]
    if head == "[]":
        return isinstance(source, list) and any(reference_at(x, rest, target) for x in source)
    return isinstance(source, dict) and reference_at(source.get(head), rest, target)
