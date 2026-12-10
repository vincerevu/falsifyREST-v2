"""Effect measurement over HTTP responses and readbacks (filters empty/HTML fallbacks)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from falsifyrest.substrate.models import Observation, Resource


@dataclass(frozen=True)
class EffectResult:
    """Measured outcome of a single read, write, or delete attempt."""

    has_effect: bool
    kind: str  # READ | WRITE | DELETE
    matched_resource: bool = False
    fingerprint: str = ""
    detail: str = ""


def canonical_fingerprint(value: Any) -> str:
    """Deterministic SHA-256 digest of a JSON-serializable structure."""
    try:
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except TypeError:
        raw = str(value)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def contains_resource(body_json: Any, resource_id: str, *, _depth: int = 0) -> bool:
    """Return True if ``resource_id`` appears as a scalar value anywhere inside ``body_json``."""
    if _depth > 12 or not resource_id:
        return False
    if isinstance(body_json, (str, int)) and not isinstance(body_json, bool):
        return str(body_json).strip() == resource_id
    if isinstance(body_json, dict):
        return any(contains_resource(v, resource_id, _depth=_depth + 1) for v in body_json.values())
    if isinstance(body_json, list):
        return any(contains_resource(item, resource_id, _depth=_depth + 1) for item in body_json)
    return False


def _is_empty_payload(obs: Observation) -> bool:
    if obs.body_json is not None:
        return obs.body_json in ({}, [], "")
    return not obs.body_text.strip()


def _matches_distinguishing_body(body_json: Any, expected_body: dict[str, Any]) -> bool:
    """Fallback match only when the response is a single object without a resource_id field."""
    if not expected_body or not isinstance(body_json, dict):
        return False
    # Never match generic short/enum/status fields across unrelated objects.
    ignored_keys = {"visibility", "status", "type", "role", "tenant", "state", "scope", "kind"}
    dumped = json.dumps(body_json, ensure_ascii=False)
    candidates = [
        str(v)
        for k, v in expected_body.items()
        if k.lower() not in ignored_keys and isinstance(v, str) and len(v.strip()) >= 10
    ]
    return bool(candidates) and any(val in dumped for val in candidates)


class EffectObserver:
    """Strict, deterministic HTTP effect detector (rejects HTML fallbacks & empty 2xx)."""

    def observe_read(
        self,
        obs: Observation,
        *,
        expected_resource: Resource | None = None,
    ) -> EffectResult:
        if obs.error:
            return EffectResult(False, "READ", detail=f"TRANSPORT_ERROR:{obs.error}")
        if not obs.is_2xx:
            return EffectResult(False, "READ", detail=f"NON_2XX:{obs.status_code}")
        if obs.is_html:
            return EffectResult(False, "READ", detail="HTML_FALLBACK")
        if _is_empty_payload(obs):
            return EffectResult(False, "READ", detail="EMPTY_BODY")

        fp = canonical_fingerprint(obs.body_json if obs.is_json else obs.body_text)
        if expected_resource is None:
            return EffectResult(True, "READ", matched_resource=True, fingerprint=fp, detail="NON_EMPTY_2XX")

        matched = False
        if obs.is_json:
            matched = contains_resource(obs.body_json, expected_resource.resource_id)
            if not matched and not expected_resource.resource_id:
                matched = _matches_distinguishing_body(obs.body_json, expected_resource.body)
        else:
            matched = expected_resource.resource_id in obs.body_text

        if not matched:
            return EffectResult(False, "READ", matched_resource=False, fingerprint=fp, detail="RESOURCE_NOT_FOUND_IN_BODY")
        return EffectResult(True, "READ", matched_resource=True, fingerprint=fp, detail="RESOURCE_MATCHED")

    def observe_write(
        self,
        write_obs: Observation,
        before_obs: Observation,
        after_obs: Observation,
        *,
        expected_changes: dict[str, Any] | None = None,
    ) -> EffectResult:
        if write_obs.error:
            return EffectResult(False, "WRITE", detail=f"TRANSPORT_ERROR:{write_obs.error}")
        if not write_obs.is_2xx:
            return EffectResult(False, "WRITE", detail=f"WRITE_NON_2XX:{write_obs.status_code}")
        if not before_obs.is_2xx or before_obs.is_html or not after_obs.is_2xx or after_obs.is_html:
            return EffectResult(False, "WRITE", detail="READBACK_INVALID")

        fp_before = canonical_fingerprint(before_obs.body_json if before_obs.is_json else before_obs.body_text)
        fp_after = canonical_fingerprint(after_obs.body_json if after_obs.is_json else after_obs.body_text)
        if fp_before == fp_after:
            return EffectResult(False, "WRITE", matched_resource=False, fingerprint=fp_after, detail="NO_STATE_CHANGE")

        if expected_changes and after_obs.is_json:
            dumped_after = json.dumps(after_obs.body_json, ensure_ascii=False)
            matched_any = any(
                (str(v) in dumped_after if not isinstance(v, bool) else json.dumps(v) in dumped_after)
                for v in expected_changes.values()
                if v is not None
            )
            if not matched_any:
                return EffectResult(False, "WRITE", matched_resource=False, fingerprint=fp_after, detail="CHANGE_NOT_OBSERVED")

        return EffectResult(True, "WRITE", matched_resource=True, fingerprint=fp_after, detail="PERSISTED_CHANGE")

    def observe_delete(
        self,
        delete_obs: Observation,
        before_obs: Observation,
        after_obs: Observation,
        *,
        resource_id: str | None = None,
    ) -> EffectResult:
        if delete_obs.error:
            return EffectResult(False, "DELETE", detail=f"TRANSPORT_ERROR:{delete_obs.error}")
        if not delete_obs.is_2xx:
            return EffectResult(False, "DELETE", detail=f"DELETE_NON_2XX:{delete_obs.status_code}")
        if not before_obs.is_2xx or before_obs.is_html:
            return EffectResult(False, "DELETE", detail="BEFORE_READBACK_INVALID")

        if after_obs.is_not_found:
            return EffectResult(True, "DELETE", matched_resource=True, detail="CONFIRMED_GONE_404")
        if after_obs.is_2xx and not after_obs.is_html and resource_id:
            if not contains_resource(after_obs.body_json, resource_id):
                return EffectResult(True, "DELETE", matched_resource=True, detail="CONFIRMED_REMOVED_FROM_READBACK")
        return EffectResult(False, "DELETE", matched_resource=False, detail="RESOURCE_STILL_PRESENT")
