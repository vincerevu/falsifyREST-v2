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

# Fields whose values the server is expected to keep unique, so a copied record's value is suffixed before a
# create. Fields the server itself reports as duplicates are learned at run time (see UNIQUE_VIOLATION_RE).
UNIQUE_LIKE_KEYS: frozenset[str] = frozenset({"slug", "email", "username", "tag", "code", "key"})
# Validation messages that report a duplicate value for a field.
UNIQUE_VIOLATION_RE = re.compile(
    r"(?i)\b(?:unique|already (?:been )?taken|already exists?|duplicated?|already in use)\b"
)
# Database integrity errors that a server passes through, naming the duplicated column (SQLite, PostgreSQL, MySQL).
UNIQUE_COLUMN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"UNIQUE constraint failed: ([\w.]+(?:, [\w.]+)*)"),
    re.compile(r"Key \(([\w, ]+)\)=\("),
    re.compile(r"Duplicate entry '[^']*' for key '(?:[\w]+\.)?([\w]+)'"),
)

# Name suffixes of untyped fields that take a number when the schema gives no type (payload generation only).
NUMERIC_NAME_SUFFIXES: tuple[str, ...] = ("_qty", "qty", "_count", "_amount")
# Static sub-path words that address a summary or setting, not a record (role lattice).
NON_RECORD_SUBPATHS: frozenset[str] = frozenset(
    {"health", "ping", "status", "version", "info", "me", "self", "schema", "count", "summary", "metrics",
     "permissions", "preferences", "settings"}
)
# Envelope keys that carry paging or status, not record content (role lattice).
META_ONLY_KEYS: frozenset[str] = frozenset(
    {"total", "count", "page", "limit", "offset", "status", "ok", "success", "message", "messages", "pagination"}
)
# Container nouns whose path parameter is usually addressed by a name or slug rather than an id.
NAMED_CONTAINER_PARAMS: tuple[str, ...] = ("repo", "repository", "project", "org", "organization", "team")
# Query parameters that name the caller or the record itself, never a foreign parent.
NON_FK_QUERY_PARAMS: frozenset[str] = frozenset({"id"}) | OWNER_FIELD_KEYS
# Last words of a text field that stores a file's location (FK injection of another owner's stored path).
FILE_PATH_FIELD_TOKENS: frozenset[str] = frozenset(
    {"path", "file", "filename", "filepath", "image", "avatar", "attachment", "document", "upload", "photo", "picture"}
)
# Query-parameter words of a filter that takes a user (the owner filter of a listing), not an org or tenant.
USER_FILTER_PARAM_MARKERS: tuple[str, ...] = ("owner", "user", "creator", "author", "account", "member")

# Scope-widening boolean query flags (``grounding/scope_flags.py``). A boolean GET query parameter widens the set a
# read returns when one of its name words (camelCase / snake_case split) is a scope word, or its description uses a
# scope phrase: ``withPartners``, ``shared``, ``includeShared``, ``withArchived``, ``showAll``. A flag whose first
# word is a state predicate (``isArchived``, ``hasLocation``) filters to that state instead, so it never qualifies.
SCOPE_WIDENING_WORDS: frozenset[str] = frozenset(
    {
        "shared", "share", "partner", "partners", "archived", "all", "others", "other", "public", "global",
        "everyone", "team", "teams", "member", "members", "collaborator", "collaborators", "group", "groups",
        "inherited", "foreign",
    }
)
SCOPE_FLAG_STATE_PREFIXES: tuple[str, ...] = ("is", "has", "can")
SCOPE_WIDENING_DESCRIPTION_RE = re.compile(
    r"(?i)\b(shared with|include[sd]? (?:the )?(?:shared|archived|partner|other|all)|partners?'|"
    r"other users|all users|from (?:all|other) (?:users|members|teams))\b"
)
# Last name word of a query parameter that carries a capability token (``key``, ``shareKey``, ``accessToken``):
# bound from a seed object field of the same name (``grounding/seed_binding.py``).
CAPABILITY_PARAM_WORDS: frozenset[str] = frozenset({"key", "token", "secret"})
# Routes of an authentication flow: a capability query parameter there is a credential exchange, not a read.
CREDENTIAL_FLOW_PATH_RE = re.compile(
    r"(?i)/(login|logout|signin|signup|register|token|refresh|password|reset|verify|oauth|auth)(/|$)"
)
# Path-parameter names too generic to identify one resource type across routes (orphan-route binding).
GENERIC_ID_PARAM_NAMES: frozenset[str] = frozenset({"id", "uuid", "key", "slug", "name", "pk", "guid", "code"})
# Last name word of an identifier parameter (``sharedViewUuid`` -> ``uuid``).
ID_NAME_WORDS: frozenset[str] = frozenset({"id", "uuid", "key", "slug", "guid", "code"})
