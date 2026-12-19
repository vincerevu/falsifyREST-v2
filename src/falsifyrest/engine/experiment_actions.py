"""Item action (POST on an item) and association experiments."""
from __future__ import annotations

from contextlib import suppress
from dataclasses import replace
from typing import Any

from falsifyrest.engine.experiment_delete import DeleteExperiments
from falsifyrest.engine.experiment_support import (
    ExperimentOutcome,
    owner_copy,
    summarize_trials,
    with_instances,
)
from falsifyrest.engine.fixture_payloads import deep_error_repair, hal_fill_missing, repair_rejected_body
from falsifyrest.engine.grant_revoke import revoke_trial_grants
from falsifyrest.engine.observer import EffectResult
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, Resource, is_soft_error_obs
from falsifyrest.substrate.openapi import match_trailing_slash


class ActionExperiments(DeleteExperiments):
    """Item action (POST on an item) and association experiments."""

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
        method: str = "POST",
        files: dict[str, tuple[str, bytes, str]] | None = None,
        action_template: str | None = None,
        action_param: str | None = None,
        target: Resource | None = None,
        revoke_grants: bool = False,
    ) -> ExperimentOutcome:
        """Controlled sub-action experiment (``POST /items/{id}/archive``, ``DELETE /projects/{id}/background``).

        ``files`` makes the request a multipart upload (``body`` then holds the form fields).
        ``action_template`` / ``action_param``: a route outside the item's path chain whose one parameter takes the
        item's id (``POST /jobs/{fooId}``) instead of ``<item path>/<suffix>``.
        ``target``: the tester's trials act on this existing object (one the tester already reads) instead of fresh
        fixtures; the owner's control still runs on a fresh fixture, the target is never deleted, and each trial
        sends its own grantee values so a repeated grant on the same object is a new one.
        ``revoke_grants`` (``grid.safe_revoke_grants``, with ``target``): once the trials are measured, each grant a
        trial made on the target is revoked (``engine/grant_revoke.py``); the result is ``metadata["grant_cleanup"]``."""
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
        raw_action_tpl = action_template or f"{ctrl_fx.resource.operation_path.rstrip('/')}/{suffix}"
        verb = method.upper()
        send_body = body if verb != "DELETE" else None
        action_op = self.client.openapi.get(verb, raw_action_tpl) if self.client.openapi else None
        action_tpl = action_op.path if action_op is not None else raw_action_tpl

        def action_path(res: Resource) -> str:
            if action_template and action_param:
                return action_template.replace(f"{{{action_param}}}", res.resource_id)
            return match_trailing_slash(f"{res.item_path.rstrip('/')}/{suffix}", action_tpl)

        action_key = f"{verb} {action_tpl}"
        owner_item_query = self.queries.queries_for(item_get_key, owner)
        owner_action_query = self.queries.queries_for(action_key, owner)
        tester_action_query = self.queries.queries_for(action_key, tester)
        ctrl_action_path = action_path(ctrl_fx.resource)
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
                    verb,
                    ctrl_action_path,
                    query=owner_action_query,
                    body=send_body,
                    files=files,
                    tag="control",
                )
            )
            # The owner's own request was refused for named body fields: drop them (same body for every actor).
            for _ in range(2):
                if not (post_ctrl.status_code in (400, 422) or is_soft_error_obs(post_ctrl)):
                    break
                repaired = repair_rejected_body(send_body, post_ctrl.body_json, post_ctrl.body_text)
                if repaired is None:
                    break
                send_body = repaired
                post_ctrl = self.client.send(
                    Probe(
                        self._next_id("pa_ctrl_repair"),
                        owner,
                        verb,
                        ctrl_action_path,
                        query=owner_action_query,
                        body=send_body,
                        files=files,
                        tag="control",
                    )
                )
            if (
                getattr(self.fixtures, "deep_payloads", False) and getattr(self.fixtures, "deep_action_bodies", True)
                and files is None
            ):
                post_ctrl, send_body = self._deep_action_repair(
                    owner, verb, ctrl_action_path, owner_action_query, action_op, send_body, post_ctrl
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
            ctrl_eff = self.observer.observe_post_action(post_ctrl, before_ctrl, after_ctrl, sent_body=send_body)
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
        treated: list[tuple[str, Any]] = []
        grants: list[tuple[Observation, str, Any]] = []
        all_clean = True
        for rep in range(repetitions):
            fx = None if target is not None else self.fixtures.create_fixture(
                owner=owner,
                collection_path=collection_path,
                parent_id=parent_id,
                parent_path=parent_path,
            )
            if fx is None and target is None:
                return ExperimentOutcome(
                    status="INCONSISTENT",
                    control_ok=True,
                    identity_verified=True,
                    reason="TRIAL_FIXTURE_PROVISION_FAILED",
                    control_observation=post_ctrl,
                    treatment_observations=tuple(t_obs),
                    treatment_effects=tuple(t_effects),
                )
            trial_res = target if fx is None else fx.resource
            trial_body = vary_grantee_values(send_body, rep + 1) if target is not None else send_body
            try:
                before = self.client.send(
                    Probe(
                        self._next_id("pa_before"),
                        owner,
                        "GET",
                        trial_res.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                treated.append((trial_res.item_path, owner_copy(before, trial_res.body)))
                post_obs = self.client.send(
                    Probe(
                        self._next_id("pa_treat"),
                        tester,
                        verb,
                        action_path(trial_res),
                        query=tester_action_query,
                        body=trial_body,
                        files=files,
                        tag=tag,
                    )
                )
                after = self.client.send(
                    Probe(
                        self._next_id("pa_after"),
                        owner,
                        "GET",
                        trial_res.item_path,
                        query=owner_item_query,
                        tag="observe",
                    )
                )
                t_obs.append(post_obs)
                if target is not None:
                    grants.append((post_obs, action_path(trial_res), trial_body))
                t_effects.append(self.observer.observe_post_action(post_obs, before, after, sent_body=trial_body))
            except ProtectedOperationError as exc:
                return ExperimentOutcome(
                    status="NOT_APPLICABLE",
                    control_ok=True,
                    identity_verified=True,
                    reason=str(exc),
                    control_observation=post_ctrl,
                )
            finally:
                if fx is not None and self.fixtures.has_delete_operation(fx.resource.item_path):
                    all_clean = self.fixtures.cleanup(fx) and all_clean

        grant_cleanup = (
            revoke_trial_grants(self, owner=owner, tester=tester, target=target, trials=grants)
            if revoke_grants and target is not None
            else None
        )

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
        outcome = with_instances(summarize_trials(post_ctrl, t_obs, t_effects), treated, owner)
        if grant_cleanup is not None:
            outcome = replace(outcome, metadata={**outcome.metadata, "grant_cleanup": grant_cleanup})
        return outcome

    def _deep_action_repair(
        self,
        owner: str,
        verb: str,
        path: str,
        query: dict[str, Any],
        action_op: Any,
        body: Any,
        obs: Observation,
    ) -> tuple[Observation, Any]:
        """Deep payloads: the owner's own action request still refused or crashed. Repair it once from the error
        (a named missing field, a bound, a duplicate), or, for a crash that names nothing, add the optional
        references the owner can fill. The repaired body is the one every actor sends."""
        if verb == "DELETE" or not isinstance(body, dict) or action_op is None:
            return obs, body
        rejected = obs.status_code in (400, 409, 422) or (obs.status_code or 0) >= 500 or is_soft_error_obs(obs)
        if not rejected or not self.client.budget.can_afford(1):
            return obs, body
        repaired = deep_error_repair(
            body, obs.body_json, obs.body_text, status=obs.status_code, schema=action_op.request_schema,
            seed=f"act_{self._seq}", pick_reference=self.fixtures._pick_reference(action_op, owner, path),
        )
        if repaired is None and obs.status_code in (400, 422):
            repaired = hal_fill_missing(body, obs.body_json, action_op.request_schema, f"act_{self._seq}")
        if repaired is None and (obs.status_code or 0) >= 500:
            refs = self.fixtures._optional_references(action_op, owner, body, path)
            repaired = {**body, **refs} if refs else None
        if repaired is None or repaired == body:
            return obs, body
        new_obs = self.client.send(
            Probe(self._next_id("pa_ctrl_repair"), owner, verb, path, query=query, body=repaired, tag="control")
        )
        return new_obs, repaired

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
        require_restorable: bool = False,
    ) -> ExperimentOutcome:
        """Controlled idempotent experiment for 2-param association routes (POST/DELETE /parent/{id}/rel/{childId}).

        With ``require_restorable`` a DELETE (owner control or tester trial) is sent only right after the owner's own
        POST (re)created the link with a clean 2xx: the experiment removes only a link it made itself."""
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

        sent_body: list[dict[str, Any] | None] = [body]

        def _send_safe(actor_name: str, http_method: str, target_path: str, label: str, req_tag: str) -> Observation:
            req_body = sent_body[0] if http_method == "POST" else None
            return self.client.send(
                Probe(self._next_id(label), actor_name, http_method, target_path, body=req_body, tag=req_tag)
            )

        # 1. Owner positive control across primary + optional fallback child IDs
        active_path = assoc_path
        ctrl_obs: Observation | None = None
        for cand_path in (assoc_path, *fallback_paths):
            try:
                if m == "DELETE":
                    prep = _send_safe(owner, "POST", cand_path, "assoc_prep", "control")
                    if require_restorable and not _is_clean_2xx(prep):
                        continue  # the link cannot be re-made here: never remove one the run did not make
                ctrl_obs = _send_safe(owner, m, cand_path, "assoc_ctrl", "control")
                if not _is_clean_2xx(ctrl_obs) and m == "POST":
                    _send_safe(owner, "DELETE", cand_path, "assoc_detach", "control")
                    ctrl_obs = _send_safe(owner, m, cand_path, "assoc_ctrl_retry", "control")
                # The owner's own request was refused for named body fields: drop them (same body for every actor).
                for _ in range(2):
                    if _is_clean_2xx(ctrl_obs) or m != "POST" or not (
                        ctrl_obs.status_code in (400, 422) or is_soft_error_obs(ctrl_obs)
                    ):
                        break
                    repaired = repair_rejected_body(sent_body[0], ctrl_obs.body_json, ctrl_obs.body_text)
                    if repaired is None:
                        break
                    sent_body[0] = repaired
                    ctrl_obs = _send_safe(owner, m, cand_path, "assoc_ctrl_repair", "control")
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
                    tprep = _send_safe(owner, "POST", active_path, "assoc_tprep", "control")
                    if require_restorable and not _is_clean_2xx(tprep):
                        return ExperimentOutcome(
                            status="INCONSISTENT",
                            control_ok=True,
                            identity_verified=True,
                            reason="ASSOC_LINK_NOT_REMADE",
                            control_observation=ctrl_obs,
                            treatment_observations=tuple(t_obs),
                            treatment_effects=tuple(t_effects),
                        )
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

        return summarize_trials(ctrl_obs, t_obs, t_effects)


def vary_grantee_values(body: Any, trial: int) -> Any:
    """``body`` with every e-mail-shaped string given a per-trial ``+t<n>`` tag (``a@x.test`` -> ``a+t1@x.test``):
    a grant repeated on the same object names a new grantee instead of one already granted."""
    if isinstance(body, dict):
        return {k: vary_grantee_values(v, trial) for k, v in body.items()}
    if isinstance(body, list):
        return [vary_grantee_values(v, trial) for v in body]
    if isinstance(body, str) and body.count("@") == 1 and " " not in body:
        local, _, domain = body.partition("@")
        if local and "." in domain:
            return f"{local}+t{trial}@{domain}"
    return body
