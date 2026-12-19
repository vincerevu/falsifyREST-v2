"""Single canonical data model shared across all layers of falsifyREST v2."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

PRIMARY_ID_KEYS: tuple[str, ...] = ("id", "uuid", "_id", "key", "slug")
COLLECTION_ENVELOPE_KEYS: tuple[str, ...] = ("items", "data", "results", "records", "entries", "rows")
# Hypermedia formats (HAL, application/hal+json) nest the item list one level deeper,
# under a container keyed by the relation name rather than at the top level.
NESTED_COLLECTION_KEYS: tuple[str, ...] = ("_embedded", "embedded")
OBJECT_WRAPPER_KEYS: tuple[str, ...] = ("data", "payload", "item", "result", "record")
SOFT_REFUSAL_PHRASES: tuple[str, ...] = (
    "insufficient permission",
    "permission denied",
    "not authorized",
    "unauthorized",
    "forbidden",
    "access denied",
    "not allowed",
)
# A client-error message that refuses access rather than rejecting the input ("no read access",
# "You do not have permission ..."): some servers answer an authorization failure with 400.
_REFUSAL_MESSAGE_RE = re.compile(
    r"(?i)(?:\bno [\w.:-]* ?access\b|\bdo(?:es)? not have (?:the )?(?:required )?permission|\bno permission\b|"
    + "|".join(re.escape(p) for p in SOFT_REFUSAL_PHRASES)
    + ")"
)
_META_REFRESH_RE = re.compile(r"(?i)http-equiv=[\"']refresh[\"'][^>]*url=[\"']?([^\"'>]+)")


def unwrap_object(body_json: Any) -> dict[str, Any] | None:
    """Unwrap one standard envelope layer (``data``/``payload``/``item``/...) if present."""
    if not isinstance(body_json, dict):
        return None
    for wrap_key in OBJECT_WRAPPER_KEYS:
        nested = body_json.get(wrap_key)
        if isinstance(nested, dict) and nested:
            return nested
    return body_json


def extract_collection_list(body_json: Any) -> list[Any] | None:
    """Return the item list from a bare JSON array or wrapped collection envelope, else None."""
    if isinstance(body_json, list):
        return body_json
    if isinstance(body_json, dict):
        for key in COLLECTION_ENVELOPE_KEYS:
            val = body_json.get(key)
            if isinstance(val, list):
                return val
        for key in NESTED_COLLECTION_KEYS:
            nested = body_json.get(key)
            if not isinstance(nested, dict):
                continue
            for item_key in COLLECTION_ENVELOPE_KEYS:
                val = nested.get(item_key)
                if isinstance(val, list):
                    return val
            nested_lists = [v for v in nested.values() if isinstance(v, list)]
            if len(nested_lists) == 1:
                return nested_lists[0]
        list_vals = [v for v in body_json.values() if isinstance(v, list)]
        if len(list_vals) == 1:
            return list_vals[0]
    return None


# Body fields through which a server states who may see an object (compared lower-cased without separators).
ACCESS_FLAG_KEYS: frozenset[str] = frozenset(
    {
        "public", "ispublic", "publiclyvisible", "publiclyaccessible", "publicaccess",
        "private", "isprivate", "shared", "isshared",
    }
)
ACCESS_LEVEL_KEYS: frozenset[str] = frozenset(
    {"visibility", "privacy", "accesslevel", "access", "accesscontrol", "sharing", "audience"}
)
OWNER_SIGNATURE_KEY = "__owner__"


def _norm_access_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def access_signature(body: Any, owner: str | None = None) -> dict[str, str]:
    """The protection status an owner's copy of an object states: its owner and the values of its top-level access
    fields (``private``, ``is_public``, ``visibility``, ...), as comparable strings. Two copies with equal values on
    every key both carry state the same protection; a key only one of them carries says nothing."""
    sig: dict[str, str] = {}
    obj = unwrap_object(body)
    if isinstance(obj, dict):
        for k, v in obj.items():
            name = _norm_access_key(k)
            if name in ACCESS_FLAG_KEYS or name in ACCESS_LEVEL_KEYS:
                if isinstance(v, (dict, list)):
                    continue
                sig[name] = str(v).strip().lower()
    if owner:
        sig[OWNER_SIGNATURE_KEY] = owner
    return sig


def signature_marks_public(sig: dict[str, str]) -> bool:
    """True when an access signature states the object is visible to everyone."""
    for k, v in sig.items():
        if k in ("private", "isprivate") and v == "false":
            continue
        if k in ACCESS_FLAG_KEYS and k not in ("private", "isprivate", "shared", "isshared") and v == "true":
            return True
        if k in ACCESS_LEVEL_KEYS and v == "public":
            return True
    return False


def is_soft_error_body(body_json: Any) -> bool:
    """Return True if a JSON object explicitly signals an application-level error envelope."""
    if not isinstance(body_json, dict):
        return False
    return str(body_json.get("status", "")).lower() == "error" or body_json.get("success") is False


def is_soft_error_obs(obs: Observation | None) -> bool:
    """Return True if a 2xx HTTP observation carries an application-level error envelope."""
    return obs is not None and obs.is_2xx and is_soft_error_body(obs.body_json)


def is_soft_auth_refusal_obs(obs: Observation | None) -> bool:
    """Detect HTTP 2xx JSON envelopes explicitly signaling an authorization refusal."""
    if obs is None or not obs.is_2xx or obs.is_html or not isinstance(obs.body_json, dict):
        return False
    body = obs.body_json
    if not is_soft_error_body(body):
        return False
    for key in COLLECTION_ENVELOPE_KEYS:
        val = body.get(key)
        if isinstance(val, list) and val:
            return False
    msg_parts = [
        str(body.get(k, ""))
        for k in ("messages", "message", "error", "detail")
        if body.get(k) is not None
    ]
    joined = " ".join(msg_parts).lower()
    return any(phrase in joined for phrase in SOFT_REFUSAL_PHRASES)


class Verdict(StrEnum):
    VIOLATED = "VIOLATED"
    SUSPECTED = "SUSPECTED"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    UNRESOLVED = "UNRESOLVED"


class ViolationBasis(StrEnum):
    SPEC_AUTHENTICATION = "SPEC_AUTHENTICATION"
    BEHAVIORAL_SCOPE = "BEHAVIORAL_SCOPE"
    ROLE_REFUSAL = "ROLE_REFUSAL"
    SUBJECT_SCOPE = "SUBJECT_SCOPE"


class EvidenceTier(StrEnum):
    REFUSAL_ANCHORED = "REFUSAL_ANCHORED"
    ROLE_CONCEPT_SPLIT = "ROLE_CONCEPT_SPLIT"
    NON_REFUSAL_SUBJECT_SCOPED = "NON_REFUSAL_SUBJECT_SCOPED"
    NON_REFUSAL_OWNER_FIELD = "NON_REFUSAL_OWNER_FIELD"


class ScopeEvidenceSource(StrEnum):
    LISTING_EXCLUSION = "LISTING_EXCLUSION"
    SERVER_REFUSAL = "SERVER_REFUSAL"
    CROSS_CHANNEL_DENIAL = "CROSS_CHANNEL_DENIAL"
    STATE_RESTRICTION = "STATE_RESTRICTION"
    REVOKED_ACCESS_PERSISTS = "REVOKED_ACCESS_PERSISTS"
    ROLE_LATTICE_INVERSION = "ROLE_LATTICE_INVERSION"
    ROLE_CHANNEL_DENIAL = "ROLE_CHANNEL_DENIAL"
    ROLE_CONCEPT_SPLIT = "ROLE_CONCEPT_SPLIT"
    FIELD_CHANNEL_DENIAL = "FIELD_CHANNEL_DENIAL"
    SUBJECT_SCOPED_EXPOSURE = "SUBJECT_SCOPED_EXPOSURE"
    OWNER_FIELD_MISMATCH = "OWNER_FIELD_MISMATCH"


@dataclass(frozen=True)
class AuthConfig:
    """Credential specification for an actor (reads secret from env by default)."""

    type: str = "bearer"  # bearer | header | cookie | query | none
    env: str | None = None
    header: str = "Authorization"
    prefix: str = "Bearer "
    cookie: str | None = None
    query: str | None = None
    static_value: str | None = None

    def resolve_secret(self) -> str | None:
        if self.type == "none":
            return None
        if self.static_value:
            return self.static_value
        if self.env:
            value = os.environ.get(self.env)
            return value if value else None
        return None


@dataclass(frozen=True)
class Actor:
    """An authenticated (or anonymous) principal participating in experiments."""

    name: str
    role: str = "user"
    tenant: str | None = None
    auth: AuthConfig | None = None
    anonymous: bool = False


@dataclass(frozen=True)
class Operation:
    """Normalized OpenAPI 3.x HTTP operation."""

    method: str
    path: str
    operation_id: str | None = None
    summary: str = ""
    # True = requires auth, False = explicitly allows anonymous, None = undeclared
    requires_auth: bool | None = None
    path_params: tuple[str, ...] = ()
    query_params: tuple[dict[str, Any], ...] = ()
    request_schema: dict[str, Any] | None = None
    request_media_type: str = "application/json"
    response_schema: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"


@dataclass(frozen=True)
class Resource:
    """A concrete object discovered or provisioned on the target API."""

    resource_id: str
    owner: str
    operation_path: str
    item_path: str
    collection_path: str | None = None
    parent_id: str | None = None
    parent_path: str | None = None
    tenant: str | None = None
    body: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Probe:
    """A single HTTP request to execute as an actor."""

    probe_id: str
    actor: str
    method: str
    path: str
    query: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    files: dict[str, tuple[str, bytes, str]] | None = None
    tag: str = ""


@dataclass(frozen=True)
class Observation:
    """Recorded HTTP outcome of executing one Probe."""

    probe: Probe
    status_code: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body_text: str = ""
    body_json: Any = None
    content_type: str = ""
    elapsed_ms: float = 0.0
    error: str | None = None
    operation_key: str | None = None

    @property
    def is_2xx(self) -> bool:
        return self.status_code is not None and 200 <= self.status_code < 300

    @property
    def is_refusal(self) -> bool:
        return self.status_code in (401, 403) or self._client_error_refuses_access or self._redirects_away

    @property
    def _client_error_refuses_access(self) -> bool:
        if self.status_code not in (400, 422) or not isinstance(self.body_json, dict):
            return False
        parts = [self.body_json.get(k) for k in ("message", "detail", "error", "msg")]
        text = " ".join(p for p in parts if isinstance(p, str))
        return bool(text) and _REFUSAL_MESSAGE_RE.search(text) is not None

    @property
    def _redirects_away(self) -> bool:
        """A redirect to another page (a sign-in form, a home page) delivers no resource: the server turned the
        request away. A redirect to the same path with or without a trailing slash is only canonicalisation."""
        if self.status_code not in (301, 302, 303, 307, 308):
            return False
        target = next((v for k, v in self.headers.items() if k.lower() == "location"), None)
        if target is None:
            m = _META_REFRESH_RE.search(self.body_text or "")
            target = m.group(1) if m else None
        if not target:
            return False
        path = re.sub(r"^[a-z][a-z0-9+.-]*://[^/]+", "", target.strip(), flags=re.I).split("?")[0].rstrip("/")
        own = (self.probe.path or "").split("?")[0].rstrip("/")
        # The probe path is relative to base_url, which may carry a prefix (/api/v1): same page if it ends the same.
        return not (path == own or (own.startswith("/") and path.endswith(own)))

    @property
    def is_not_found(self) -> bool:
        return self.status_code in (404, 410)

    @property
    def is_denied(self) -> bool:
        return self.status_code in (401, 403, 404, 410) or self.is_refusal

    @property
    def is_json(self) -> bool:
        return self.body_json is not None

    @property
    def is_html(self) -> bool:
        ct = self.content_type.lower()
        if "text/html" in ct:
            return True
        stripped = self.body_text.lstrip()[:32].lower()
        return stripped.startswith("<!doctype html") or stripped.startswith("<html")


@dataclass(frozen=True)
class Anchor:
    """Server-side evidence anchor justifying why a tester is outside allowed scope."""

    kind: str  # SERVER_REFUSAL | LISTING_EXCLUSION | SPEC_AUTHENTICATION | ROLE_REFUSAL | SUBJECT_SCOPED
    source: ScopeEvidenceSource | None
    operation: str
    actor: str
    statuses: tuple[int, ...] = ()
    detail: str = ""


@dataclass
class CaseResult:
    """Outcome of evaluating one authorization case (from grid or global oracle)."""

    case_id: str
    operation: str
    tester: str
    verdict: Verdict
    reason: str
    owner: str | None = None
    resource_id: str | None = None
    violation_basis: ViolationBasis | None = None
    evidence_tier: EvidenceTier | None = None
    anchors: list[Anchor] = field(default_factory=list)
    measurements: dict[str, Any] = field(default_factory=dict)
    confidence: int = 0


@dataclass
class Finding:
    """Grouped, high-signal finding persisted into findings.json."""

    finding_id: str
    title: str
    operation: str
    tester: str
    verdict: Verdict
    violation_basis: ViolationBasis
    evidence_tier: EvidenceTier
    confidence: int
    owner: str | None = None
    case_ids: list[str] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)
    summary: str = ""
