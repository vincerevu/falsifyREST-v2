"""Every natural-language word list the scanner uses outside the verdict rule, in one place.

These lists are name priors: they steer which experiments run and how actors and fields are read, so a renamed
API can change what the scanner tries. Keeping them here makes that dependence visible and auditable (the
rename test in the evaluation targets exactly these lists). Values are unchanged from where they used to live.
"""
from __future__ import annotations

import re

# Actor roles, matched as substrings of the role an operator declares in the run configuration.
ADMIN_ROLE_WORDS: tuple[str, ...] = ("admin", "super", "root", "host")
READONLY_ROLE_WORDS: tuple[str, ...] = ("guest", "viewer", "reader", "readonly", "read_only", "observer", "auditor")

# Response fields that name an object's owner.
OWNER_FIELD_KEYS: frozenset[str] = frozenset(
    {
        "ownerid",
        "owner_id",
        "creatorid",
        "creator_id",
        "userid",
        "user_id",
        "authorid",
        "author_id",
        "createdby",
        "created_by",
        "owner",
        "creator",
        "author",
    }
)
OWNER_ENTRY_KEYS: tuple[str, ...] = ("creatorid", "ownerid", "userid", "authorid", "createdby", "creator", "owner")
NESTED_OWNER_KEYS: tuple[str, ...] = ("owner", "creator", "author")

# Parameter and field names that carry a user or member identity.
DIRECT_USER_PARAM_WORDS: tuple[str, ...] = ("creator", "owner", "user", "author")
# Fields that can address an object instead of its numeric id (a share link's hash, a slug).
ALTERNATE_ID_KEYS: frozenset[str] = frozenset({"hash", "uuid", "slug", "key", "identifier", "share_hash", "code"})
# Values of a caller-relative role field (the caller's own role on the object) that make the caller its owner.
CALLER_OWNER_ROLE_VALUES: frozenset[str] = frozenset({"owner", "creator"})
PRINCIPAL_PARAM_STEMS: tuple[str, ...] = ("user", "member", "account", "principal")
PRINCIPAL_PATH_STEMS: tuple[str, ...] = ("user", "member")
MEMBER_FIELD_WORDS: tuple[str, ...] = ("user", "member", "principal", "email", "account")
USER_DIRECTORY_NOUNS: frozenset[str] = frozenset(
    {"user", "users", "member", "members", "profile", "profiles", "people", "account", "accounts"}
)

# Path patterns.
AUTH_FLOW_PATH_RE = re.compile(
    r"(?i)/(login|logout|auth|signin|signup|register|token|refresh|password|reset|verify|me|self|oauth)(/|$)"
)
SELF_OR_AUTH_PATH_RE = re.compile(r"(?i)/(me|self|whoami|profile|userinfo|login|logout|auth|token|refresh)(/|$)")
NON_CHANNEL_PATH_RE = re.compile(r"(?i)/(health|healthz|ping|status|version|me|self|whoami|login|logout|auth|org)(/|$)")
# Paths treated as public metadata when the spec inherits (does not state) a security requirement. This list
# suppresses a SPEC_AUTHENTICATION verdict, so it is the one prior that reaches a conclusion; see the evaluation notes.
PUBLIC_META_PATH_RE = re.compile(
    r"(?:^|/)(?:version|info|healthz?|ping|status|licenses?|templates?|search|settings/(?:ui|api|attachment|repository))(?:/|$)",
    re.IGNORECASE,
)
