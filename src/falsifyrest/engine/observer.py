"""Effect measurement over HTTP responses and readbacks (filters empty/HTML fallbacks)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from falsifyrest.substrate.models import (
    PRIMARY_ID_KEYS,
    Observation,
    Resource,
    extract_collection_list,
    is_soft_error_obs,
    unwrap_object,
)

_IGNORED_LEAK_KEYS = frozenset(
    {"id", "visibility", "status", "rowstatus", "type", "role", "tenant", "state", "scope", "kind"}
)


@dataclass(frozen=True)
class EffectResult:
    """Measured outcome of a single read, write, delete, or post-action attempt."""

    has_effect: bool
    kind: str  # READ | WRITE | DELETE | POST_ACTION
    matched_resource: bool = False
    fingerprint: str = ""
    detail: str = ""
    evidence_tags: tuple[str, ...] = ()


def canonical_fingerprint(value: Any) -> str:
    """Deterministic SHA-256 digest of a JSON-serializable structure."""
    try:
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except TypeError:
        raw = str(value)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def collection_contains_item_id(body_json: Any, resource_id: str) -> bool | None:
    """Return True/False if ``resource_id`` is a primary item ID in collection ``body_json``, or None if not a list."""
    items = extract_collection_list(body_json)
    if items is None or not resource_id:
        return None
    suffix = f"/{resource_id}"
    for item in items:
        if isinstance(item, dict):
            for key in PRIMARY_ID_KEYS:
                val = item.get(key)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip() == resource_id:
                    return True
            name_val = item.get("name")
            if isinstance(name_val, str):
                text = name_val.strip()
                if text == resource_id or text.endswith(suffix):
                    return True
    return False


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


def _path_addresses(obs: Observation, resource_id: str) -> bool:
    """True when the request path names ``resource_id`` as one of its segments."""
    if not resource_id:
        return False
    return resource_id in [seg for seg in obs.probe.path.split("?", 1)[0].split("/") if seg]


def _is_empty_payload(obs: Observation) -> bool:
    if obs.body_json is not None:
        if obs.body_json in ({}, [], ""):
            return True
        return (
            isinstance(obs.body_json, dict)
            and set(obs.body_json) == {"data"}
            and obs.body_json["data"] in (None, {}, [], "")
        )
    return not obs.body_text.strip()


def _matches_distinguishing_body(body_json: Any, expected_body: dict[str, Any]) -> bool:
    """Fallback match only when the response is a single object without a resource_id field."""
    if not expected_body or not isinstance(body_json, dict):
        return False
    dumped = json.dumps(body_json, ensure_ascii=False)
    candidates = [
        str(v)
        for k, v in expected_body.items()
        if k.lower() not in _IGNORED_LEAK_KEYS and isinstance(v, str) and len(v.strip()) >= 10
    ]
    return bool(candidates) and any(val in dumped for val in candidates)


def _extract_owner_content_strings(body_json: Any, *, _depth: int = 0) -> set[str]:
    """Collect non-trivial scalar content strings from an owner's object for response-leak detection."""
    if _depth > 6 or body_json is None:
        return set()
    if isinstance(body_json, dict):
        out: set[str] = set()
        for k, v in body_json.items():
            if k.lower() in _IGNORED_LEAK_KEYS:
                continue
            if isinstance(v, str) and len(v.strip()) >= 8:
                out.add(v.strip())
            elif isinstance(v, (dict, list)):
                out |= _extract_owner_content_strings(v, _depth=_depth + 1)
        return out
    if isinstance(body_json, list):
        out = set()
        for item in body_json[:5]:
            out |= _extract_owner_content_strings(item, _depth=_depth + 1)
        return out
    return set()


def _detect_response_leak(
    action_obs: Observation,
    before_obs: Observation,
    *,
    sent_values: dict[str, Any] | None = None,
) -> bool:
    """Return True if a write/action response returned owner content not sent by the caller."""
    if not action_obs.is_2xx or not action_obs.is_json or not before_obs.is_json:
        return False
    owner_strings = _extract_owner_content_strings(before_obs.body_json)
    if not owner_strings:
        return False
    sent_str = json.dumps(sent_values, ensure_ascii=False) if sent_values else ""
    dumped_resp = json.dumps(action_obs.body_json, ensure_ascii=False)
    for val in owner_strings:
        if val in sent_str:
            continue
        if val in dumped_resp:
            return True
    return False


def _changed_fields(before_json: Any, after_json: Any, expected_changes: dict[str, Any] | None) -> list[str]:
    """Identify field names whose values changed between ``before_json`` and ``after_json``."""
    tags: list[str] = []
    if expected_changes:
        for k in expected_changes:
            tags.append(f"field:{k}")
    b_map = unwrap_object(before_json)
    a_map = unwrap_object(after_json)
    if b_map is not None and a_map is not None:
        for k, a_val in a_map.items():
            if k in b_map and b_map[k] != a_val:
                tag = f"field:{k}"
                if tag not in tags:
                    tags.append(tag)
    return tags


def _is_sub_read_of(obs: Observation, resource: Resource) -> bool:
    """``resource`` is a sub-read of a parent record (``<parent item>/<word>``): the request names the parent's id
    as a path segment, but not as the last one."""
    if resource.parent_path is None or not resource.resource_id:
        return False
    segs = [seg for seg in obs.probe.path.split("?", 1)[0].split("/") if seg]
    return bool(segs) and segs[-1] != resource.resource_id and resource.resource_id in segs[:-1]


def _names_qualified(body: Any, resource_id: str, obs: Observation) -> bool:
    """``body`` is one object whose ``name`` is ``<qualifier>/<resource_id>`` and the request path names the
    qualifier too (so a same-named record under another parent never matches)."""
    name = body.get("name") if isinstance(body, dict) else None
    if not resource_id or not isinstance(name, str) or not name.strip().endswith(f"/{resource_id}"):
        return False
    qualifier = [q for q in name.strip()[: -len(resource_id) - 1].split("/") if q]
    segs = set(obs.probe.path.split("?", 1)[0].split("/"))
    return bool(qualifier) and all(q in segs for q in qualifier) and resource_id in segs


def _sub_read_content(body_json: Any) -> Any | None:
    """What a sub-read shows: its records when it is a collection (the envelope's paging and timestamps are not
    content), else the object itself; None when there is nothing in it."""
    items = extract_collection_list(body_json)
    if items is not None:
        return items or None
    return body_json if body_json not in (None, {}, [], "") else None


class EffectObserver:
    """Strict, deterministic HTTP effect detector (rejects HTML fallbacks & empty 2xx).

    ``sub_read_content`` (deep grounding): a sub-read of a record (``GET /things/{id}/summary``) whose JSON never
    names the record's id still shows the record when it is non-empty; another actor's read counts only when its
    content equals the owner's (the rule downloads already follow). A record read by its short name also matches a
    body whose ``name`` is ``<qualifier>/<short name>``. Both off by default. ``sub_read_owner_control``
    (``GridConfig.sub_read_content``) switches off the first one alone: with it False a sub-read is matched on the
    record's id as before deep grounding, and the qualified-name match stays.
    """

    def __init__(self, *, sub_read_content: bool = False, sub_read_owner_control: bool = True) -> None:
        self.sub_read_content = sub_read_content
        self.sub_read_owner_control = sub_read_owner_control
        # Sub-read content seen per route template: content fingerprint -> the parents (item paths) it was read under.
        # Content seen under two different parents is the route's static or global content, not either parent's.
        self._sub_read_seen: dict[str, dict[str, set[str]]] = {}

    def note_sub_read_content(self, resource: Resource, content_fp: str) -> None:
        """Record that ``resource``'s sub-read (under its parent) showed content ``content_fp``."""
        if not content_fp or not resource.parent_path:
            return
        seen = self._sub_read_seen.setdefault(resource.operation_path, {})
        seen.setdefault(content_fp, set()).add(resource.parent_path.rstrip("/"))

    def sub_read_parents_seen(self, operation_path: str) -> int:
        """How many different parents a sub-read route has been read under (any content)."""
        parents: set[str] = set()
        for under in self._sub_read_seen.get(operation_path, {}).values():
            parents |= under
        return len(parents)

    def sub_read_not_specific(self, resource: Resource, content_fp: str) -> bool:
        """``content_fp`` was also read under another parent than ``resource``'s: it says nothing about this one."""
        if not content_fp or not resource.parent_path:
            return False
        under = self._sub_read_seen.get(resource.operation_path, {}).get(content_fp, set())
        return bool(under - {resource.parent_path.rstrip("/")})

    def observe_read(
        self,
        obs: Observation,
        *,
        expected_resource: Resource | None = None,
        collection_mode: bool = False,
        control_fingerprint: str | None = None,
    ) -> EffectResult:
        """Did ``obs`` show the record? ``control_fingerprint`` is the owner's read of the same record: a
        download that never names its id counts as the record only when it equals that read."""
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
            if collection_mode and expected_resource.resource_id:
                in_col = collection_contains_item_id(obs.body_json, expected_resource.resource_id)
                matched = in_col if in_col is not None else contains_resource(obs.body_json, expected_resource.resource_id)
            else:
                matched = contains_resource(obs.body_json, expected_resource.resource_id)
            if not matched and not expected_resource.resource_id:
                matched = _matches_distinguishing_body(obs.body_json, expected_resource.body)
        else:
            matched = expected_resource.resource_id in obs.body_text
            if not matched and control_fingerprint in (None, fp) and _path_addresses(obs, expected_resource.resource_id):
                # A download (file, image, export) is the record's content and never names its own id; the
                # request addressed the record, so non-empty content is the record (for another actor: the same
                # content the owner read). Whether that actor may see it is still decided by refusal anchors.
                # A path that names no record (``/posts/export``) says nothing about this one.
                return EffectResult(True, "READ", matched_resource=True, fingerprint=fp, detail="OPAQUE_CONTENT")

        if not matched and self.sub_read_content and obs.is_json and not collection_mode:
            # A record addressed by its short name may carry only its qualified name (``<parent>/<name>``), the
            # same rule a listing item already gets (``collection_contains_item_id``).
            matched = _names_qualified(unwrap_object(obs.body_json), expected_resource.resource_id, obs)
        if (
            not matched and self.sub_read_content and self.sub_read_owner_control and obs.is_json
            and _is_sub_read_of(obs, expected_resource)
        ):
            content = _sub_read_content(obs.body_json)
            content_fp = canonical_fingerprint(content) if content is not None else ""
            if content is not None:
                self.note_sub_read_content(expected_resource, content_fp)
                if self.sub_read_not_specific(expected_resource, content_fp):
                    # The same content under two different parents (or the tester's own parent) is the route's
                    # static or global content: it shows neither record.
                    return EffectResult(
                        False, "READ", matched_resource=False, fingerprint=content_fp,
                        detail="SUB_READ_CONTENT_NOT_SPECIFIC",
                    )
            if content is not None and control_fingerprint in (None, content_fp):
                return EffectResult(
                    True, "READ", matched_resource=True, fingerprint=content_fp, detail="SUB_READ_CONTENT"
                )
        if not matched:
            return EffectResult(
                False, "READ", matched_resource=False, fingerprint=fp, detail="RESOURCE_NOT_FOUND_IN_BODY"
            )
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
        if is_soft_error_obs(write_obs):
            return EffectResult(False, "WRITE", detail="WRITE_SOFT_ERROR_2XX")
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
                return EffectResult(
                    False, "WRITE", matched_resource=False, fingerprint=fp_after, detail="CHANGE_NOT_OBSERVED"
                )

        tags = _changed_fields(before_obs.body_json, after_obs.body_json, expected_changes)
        if _detect_response_leak(write_obs, before_obs, sent_values=expected_changes):
            tags.append("response_leak")

        return EffectResult(
            True,
            "WRITE",
            matched_resource=True,
            fingerprint=fp_after,
            detail="PERSISTED_CHANGE",
            evidence_tags=tuple(tags),
        )

    def observe_delete(
        self,
        delete_obs: Observation,
        before_obs: Observation,
        after_obs: Observation,
        *,
        resource_id: str | None = None,
        collection_after_obs: Observation | None = None,
    ) -> EffectResult:
        if delete_obs.error:
            return EffectResult(False, "DELETE", detail=f"TRANSPORT_ERROR:{delete_obs.error}")
        if not delete_obs.is_2xx:
            return EffectResult(False, "DELETE", detail=f"DELETE_NON_2XX:{delete_obs.status_code}")
        if is_soft_error_obs(delete_obs):
            return EffectResult(False, "DELETE", detail="DELETE_SOFT_ERROR_2XX")
        if not before_obs.is_2xx or before_obs.is_html:
            return EffectResult(False, "DELETE", detail="BEFORE_READBACK_INVALID")

        if after_obs.is_not_found:
            return EffectResult(
                True, "DELETE", matched_resource=True, detail="CONFIRMED_GONE_404", evidence_tags=("deleted",)
            )
        if after_obs.is_2xx and not after_obs.is_html:
            if _is_empty_payload(after_obs):
                return EffectResult(
                    True, "DELETE", matched_resource=True, detail="CONFIRMED_EMPTY_READBACK", evidence_tags=("deleted",)
                )
            if resource_id and not contains_resource(after_obs.body_json, resource_id):
                return EffectResult(
                    True,
                    "DELETE",
                    matched_resource=True,
                    detail="CONFIRMED_REMOVED_FROM_READBACK",
                    evidence_tags=("deleted",),
                )
        # Some APIs return 500/403, a 200 text/html SPA fallback, or a changed 2xx wrapper when reading
        # a deleted item by ID; require independent confirmation that the item's primary ID disappeared
        # from the owner's collection listing.
        after_indicates_change = (
            (after_obs.status_code is not None and after_obs.status_code >= 400)
            or (after_obs.is_html and before_obs.is_json)
            or (
                after_obs.is_2xx
                and not after_obs.is_html
                and canonical_fingerprint(after_obs.body_json if after_obs.is_json else after_obs.body_text)
                != canonical_fingerprint(before_obs.body_json if before_obs.is_json else before_obs.body_text)
            )
        )
        if (
            after_indicates_change
            and resource_id
            and collection_after_obs is not None
            and collection_after_obs.is_2xx
            and collection_after_obs.is_json
            and not collection_after_obs.is_html
            and collection_contains_item_id(collection_after_obs.body_json, resource_id) is False
        ):
            return EffectResult(
                True,
                "DELETE",
                matched_resource=True,
                detail="CONFIRMED_GONE_VIA_COLLECTION_READBACK",
                evidence_tags=("deleted",),
            )
        return EffectResult(False, "DELETE", matched_resource=False, detail="RESOURCE_STILL_PRESENT")

    def observe_post_action(
        self,
        post_obs: Observation,
        before_obs: Observation,
        after_obs: Observation | None = None,
        *,
        sent_body: dict[str, Any] | None = None,
    ) -> EffectResult:
        """Evaluate a POST sub-action on a resource (e.g., pin/archive/bookmark)."""
        if post_obs.error:
            return EffectResult(False, "POST_ACTION", detail=f"TRANSPORT_ERROR:{post_obs.error}")
        if not post_obs.is_2xx or post_obs.is_html:
            return EffectResult(False, "POST_ACTION", detail=f"POST_NON_2XX:{post_obs.status_code}")
        if is_soft_error_obs(post_obs):
            return EffectResult(False, "POST_ACTION", detail="POST_SOFT_ERROR_2XX")

        tags: list[str] = []
        state_changed = False
        if (
            after_obs is not None
            and before_obs.is_2xx
            and after_obs.is_2xx
            and not before_obs.is_html
            and not after_obs.is_html
        ):
            fp_before = canonical_fingerprint(before_obs.body_json if before_obs.is_json else before_obs.body_text)
            fp_after = canonical_fingerprint(after_obs.body_json if after_obs.is_json else after_obs.body_text)
            if fp_before != fp_after:
                state_changed = True
                tags.extend(_changed_fields(before_obs.body_json, after_obs.body_json, sent_body))

        leaked = _detect_response_leak(post_obs, before_obs, sent_values=sent_body)
        if leaked:
            tags.append("response_leak")

        # Accept POST sub-action effect if state visibly changed, response leaked owner data,
        # or the server returned a non-empty JSON confirmation body (e.g. action record).
        non_empty_confirmation = post_obs.is_json and not _is_empty_payload(post_obs)
        if state_changed or leaked or non_empty_confirmation:
            return EffectResult(
                True,
                "POST_ACTION",
                matched_resource=True,
                fingerprint=canonical_fingerprint(post_obs.body_json if post_obs.is_json else post_obs.body_text),
                detail="POST_ACTION_APPLIED",
                evidence_tags=tuple(dict.fromkeys(tags)),
            )
        return EffectResult(False, "POST_ACTION", matched_resource=False, detail="NO_OBSERVABLE_POST_EFFECT")
