"""Isolated fallback keyword priors for experiment selection.

Rules:
- NEVER imported by ``verdict/adjudicator.py``.
- Controlled by ``enabled: bool`` so ablations can disable name priors cleanly.
- Every match returns provenance ``NAME_PRIOR`` so reports can count name-dependent choices.
"""
from __future__ import annotations

from dataclasses import dataclass

PROVENANCE_NAME_PRIOR = "NAME_PRIOR"

SELF_IDENTITY_PATH_MARKERS: tuple[str, ...] = (
    "/me",
    "/self",
    "/whoami",
    "/profile",
    "/userinfo",
    "/current-user",
    "/current_user",
    "/account",
)

PRINCIPAL_FIELD_NAMES: frozenset[str] = frozenset(
    {"id", "userid", "user_id", "principalid", "accountid", "username", "email", "sub"}
)

ROLE_FIELD_NAMES: frozenset[str] = frozenset(
    {"role", "roles", "permission", "permissions", "privilege", "level", "group"}
)

ID_FIELD_NAMES: tuple[str, ...] = ("id", "uuid", "_id", "key", "slug")

ACCESS_CONTROL_FIELD_MARKERS: tuple[str, ...] = (
    "visibility",
    "public",
    "private",
    "shared",
    "access",
    "scope",
    "permission",
)

OPEN_VALUE_WORDS: tuple[str, ...] = ("public", "everyone", "all", "anyone", "open", "global", "external")
RESTRICTIVE_VALUE_WORDS: tuple[str, ...] = ("private", "owner", "hidden", "restricted", "personal", "draft", "self")

OWNER_QUERY_PARAM_MARKERS: tuple[str, ...] = (
    "owner",
    "user",
    "creator",
    "author",
    "account",
    "member",
    "tenant",
    "org",
)

MEMBERSHIP_PATH_MARKERS: tuple[str, ...] = (
    "member",
    "members",
    "share",
    "shares",
    "collaborator",
    "collaborators",
    "grant",
    "grants",
    "invite",
    "invites",
    "permission",
    "permissions",
    "acl",
)

LOW_PRIVILEGE_ROLE_WORDS: tuple[str, ...] = ("guest", "viewer", "reader", "read", "observer", "member", "user")
HIGH_PRIVILEGE_ROLE_WORDS: tuple[str, ...] = ("super", "root", "owner", "admin", "manager", "editor", "write")


@dataclass(frozen=True)
class NamePriors:
    """Switchable facade over keyword priors for clean ablation (on/off)."""

    enabled: bool = True

    def is_self_identity_path(self, path: str) -> bool:
        if not self.enabled:
            return False
        low = path.lower().rstrip("/")
        return any(low.endswith(marker) for marker in SELF_IDENTITY_PATH_MARKERS)

    def is_access_control_field(self, field_name: str) -> bool:
        if not self.enabled:
            return False
        low = field_name.lower()
        return any(marker in low for marker in ACCESS_CONTROL_FIELD_MARKERS)

    def classify_access_enum_value(self, value: str) -> str | None:
        """Return 'OPEN', 'RESTRICTED', or None."""
        if not self.enabled:
            return None
        low = value.lower()
        is_open = any(w in low for w in OPEN_VALUE_WORDS)
        is_restricted = any(w in low for w in RESTRICTIVE_VALUE_WORDS)
        if is_open and not is_restricted:
            return "OPEN"
        if is_restricted and not is_open:
            return "RESTRICTED"
        return None

    def is_owner_query_param(self, param_name: str) -> bool:
        if not self.enabled:
            return False
        low = param_name.lower()
        return any(marker in low for marker in OWNER_QUERY_PARAM_MARKERS)

    def is_membership_path(self, path: str) -> bool:
        if not self.enabled:
            return False
        segments = [seg.lower() for seg in path.split("/") if seg and not seg.startswith("{")]
        return any(seg in MEMBERSHIP_PATH_MARKERS for seg in segments)
