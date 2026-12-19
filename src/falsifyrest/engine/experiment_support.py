"""Outcome type and pure helpers shared by the experiment runners."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from falsifyrest.engine.observer import EffectResult, canonical_fingerprint
from falsifyrest.substrate.models import Observation, access_signature, is_soft_error_obs, unwrap_object

OPPOSITE_VALUE_PAIRS: dict[str, str] = {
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


def adapt_changes_to_before(changes: dict[str, Any], before_body: Any) -> dict[str, Any]:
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
            if upper in OPPOSITE_VALUE_PAIRS:
                flipped = OPPOSITE_VALUE_PAIRS[upper]
                adapted[k] = flipped.lower() if target_val.islower() else flipped
            else:
                adapted[k] = f"{target_val}-mut"
        elif isinstance(target_val, int):
            adapted[k] = target_val + 1
        else:
            adapted[k] = target_val
    return adapted


def should_check_collection_after_delete(del_obs: Observation, before_obs: Observation, after_obs: Observation) -> bool:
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


def with_instances(outcome: ExperimentOutcome, treated: list[tuple[str, Any]], owner: str) -> ExperimentOutcome:
    """``outcome`` with the objects the tester's requests acted on (``metadata["instances"]``) and the protection
    status the owner's own copy of each stated just before (``metadata["instance_access"]``)."""
    if not treated:
        return outcome
    access = {path: access_signature(body, owner) for path, body in treated}
    return replace(
        outcome,
        metadata={**outcome.metadata, "instances": tuple(dict.fromkeys(p for p, _ in treated)), "instance_access": access},
    )


def owner_copy(before: Observation, fallback: Any) -> Any:
    """The owner's copy of a fixture: its read just before the treatment, else the body it was created with."""
    if before.is_2xx and not is_soft_error_obs(before) and isinstance(before.body_json, dict):
        return before.body_json
    return fallback


def extract_field_id(body: Any, field_name: str) -> str | None:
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


def summarize_trials(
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
    # The owner's identical request changed the record and the tester's, accepted every time, changed nothing:
    # the server applied its scope without saying so. Same field, same observer, so the change was observable.
    ignored = bool(treatment_obs) and len(treatment_effects) == len(treatment_obs) and all(
        o.is_2xx and not is_soft_error_obs(o) for o in treatment_obs
    ) and all(not e.has_effect and e.kind in ("WRITE", "DELETE", "POST_ACTION") for e in treatment_effects)
    if treatment_obs and (ignored or all(o.is_denied for o in treatment_obs)):
        return ExperimentOutcome(
            status="DENIED_REPRODUCED",
            control_ok=True,
            identity_verified=True,
            reason="ALL_TREATMENTS_IGNORED" if ignored else "ALL_TREATMENTS_DENIED",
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
