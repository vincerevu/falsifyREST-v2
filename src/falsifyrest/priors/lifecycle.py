"""Name priors for lifecycle states, sharing routes and object fingerprints (ownership synthesis, channel discovery).

Like ``vocabulary``: these words steer which experiments run, so they are kept in one auditable place.
"""
from __future__ import annotations

# POST item sub-actions that move an object into another lifecycle state (``POST /things/{id}/archive``).
STATE_ACTION_WORDS: frozenset[str] = frozenset(
    {
        "archive", "unarchive", "close", "reopen", "open", "publish", "unpublish", "approve", "reject", "complete",
        "finish", "start", "stop", "pause", "resume", "cancel", "run", "trigger", "execute", "executions", "activate",
        "deactivate", "lock", "unlock", "freeze", "submit", "finalize", "star", "pin", "hide", "restore",
    }
)
# Sub-action or status words that destroy data or reach outside the disposable object: never invoked as a state change.
DESTRUCTIVE_STATE_WORDS: frozenset[str] = frozenset(
    {
        "delete", "deleted", "remove", "removed", "destroy", "destroyed", "purge", "purged", "wipe", "reset", "revoke",
        "revoked", "transfer", "ban", "banned", "terminate", "erase", "drop", "trash", "trashed", "disable", "disabled",
        "suspend", "suspended", "deactivated",
    }
)
# Writable fields whose enum values are lifecycle states.
STATE_FIELD_WORDS: tuple[str, ...] = ("status", "state", "stage", "phase", "lifecycle", "progress")

# Item sub-routes through which an owner grants another principal access to an object.
SHARE_ROUTE_WORDS: frozenset[str] = frozenset(
    {
        "members", "share", "shares", "sharing", "invitations", "invites", "invite", "collaborators", "grants",
        "permissions", "acl",
    }
)
# Request fields of a share route: the grantee and the access level (lowest first when picking an enum value).
SHARE_GRANTEE_FIELD_WORDS: tuple[str, ...] = ("user", "member", "principal", "email", "account", "collaborator", "invitee")
SHARE_LEVEL_FIELD_WORDS: tuple[str, ...] = ("role", "permission", "access", "level", "privilege", "right")
LOW_ACCESS_WORDS: tuple[str, ...] = ("read", "view", "guest", "reader", "viewer", "member", "user", "observer")

# Values too common to identify an object (fingerprints, channel discovery).
COMMON_VALUE_TOKENS: frozenset[str] = frozenset(
    {
        "default", "example", "string", "active", "enabled", "disabled", "private", "public", "internal", "pending",
        "created", "updated", "deleted", "archived", "published", "draft", "unknown", "success", "failure", "error",
        "completed", "inactive", "regular", "standard", "english", "undefined", "unnamed", "untitled", "application",
        "administrator", "customer", "personal", "workspace", "organization",
    }
)
# Fields never used as fingerprints: they carry credentials or are shared by construction.
FINGERPRINT_SKIP_FIELD_WORDS: tuple[str, ...] = (
    "password", "secret", "token", "apikey", "api_key", "credential", "hash", "salt", "signature", "authorization",
    "url", "href", "link", "created", "updated", "modified", "date", "time", "timestamp", "etag", "version",
)
