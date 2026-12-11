"""Single canonical data model shared across all layers of falsifyREST v2."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    VIOLATED = "VIOLATED"
    SUSPECTED = "SUSPECTED"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    UNRESOLVED = "UNRESOLVED"


class ViolationBasis(str, Enum):
    SPEC_AUTHENTICATION = "SPEC_AUTHENTICATION"
    BEHAVIORAL_SCOPE = "BEHAVIORAL_SCOPE"
    ROLE_REFUSAL = "ROLE_REFUSAL"
    SUBJECT_SCOPE = "SUBJECT_SCOPE"


class EvidenceTier(str, Enum):
    REFUSAL_ANCHORED = "REFUSAL_ANCHORED"
    ROLE_CONCEPT_SPLIT = "ROLE_CONCEPT_SPLIT"
    NON_REFUSAL_SUBJECT_SCOPED = "NON_REFUSAL_SUBJECT_SCOPED"
    NON_REFUSAL_OWNER_FIELD = "NON_REFUSAL_OWNER_FIELD"


class ScopeEvidenceSource(str, Enum):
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
        return self.status_code in (401, 403)

    @property
    def is_not_found(self) -> bool:
        return self.status_code in (404, 410)

    @property
    def is_denied(self) -> bool:
        return self.status_code in (401, 403, 404, 410)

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
