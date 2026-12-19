"""Protected operation patterns that must never be invoked during scanning.

These safety priors prevent the scanner from revoking its own test tokens or
deleting its own test accounts.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

DEFAULT_PROTECTED_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)/(logout|signout|sign-out|log-out)(/|$)"),
    re.compile(r"(?i)/auth/(revoke|invalidate|logout)(/|$)"),
    re.compile(r"(?i)/tokens?/revoke(/|$)"),
    re.compile(r"(?i)/(users?|accounts?)/(me|self)/?(delete|deactivate|disable)?$"),
    re.compile(r"(?i)/password/(reset|change|forgot)(/|$)"),
)

_DESTRUCTIVE_METHODS = frozenset({"DELETE", "POST", "PUT", "PATCH"})


def is_protected_operation(
    method: str,
    path: str,
    *,
    explicit_protected: Iterable[str] = (),
) -> bool:
    """Return True if invoking ``method path`` could destroy test credentials/accounts."""
    norm_method = method.strip().upper()
    norm_path = path.split("?", 1)[0].strip()

    for entry in explicit_protected:
        cleaned = entry.strip()
        if not cleaned:
            continue
        if " " in cleaned:
            p_method, p_path = cleaned.split(" ", 1)
            if p_method.upper() == norm_method and p_path.strip() == norm_path:
                return True
        elif cleaned == norm_path:
            return True

    if norm_method in _DESTRUCTIVE_METHODS:
        for pattern in DEFAULT_PROTECTED_PATH_PATTERNS:
            if pattern.search(norm_path):
                # Allow GET /users/me (self-identity check), only block destructive methods on /me
                return True
    return False


# Side-effect safeguard (``safe_global_config``): words that name a configuration or settings singleton.
GLOBAL_CONFIG_WORDS: frozenset[str] = frozenset(
    {
        "config", "configs", "configuration", "configurations", "setting", "settings",
        "permission", "permissions", "preference", "preferences",
    }
)
# Scope words that mark a singleton only on an update (PUT/PATCH of the path itself): on a POST they name who may
# call a function (``POST /admin/maintenance/clean``), whose refusal of a lower role is what the BFLA oracles test.
GLOBAL_SCOPE_WORDS: frozenset[str] = frozenset({"admin", "system"})
_WORD_RE = re.compile(r"[A-Za-z][a-z]*|[A-Z]+(?![a-z])|\d+")


def _words(text: str) -> set[str]:
    return {w.lower() for w in _WORD_RE.findall(text or "")}


def global_config_operations(operations: Iterable[object]) -> frozenset[str]:
    """Keys of the state-changing operations that address a singleton or global configuration: no object id in the
    path, not a create (no item route below the path), and a path segment, operationId, summary or tag that names a
    configuration word (``GLOBAL_CONFIG_WORDS``; ``GLOBAL_SCOPE_WORDS`` only for a PUT/PATCH). Sending one changes state every later case reads (a retrieval
    configuration, the default permissions of every user), and there is no object to clean up afterwards."""
    ops = list(operations)
    templates = {str(getattr(op, "path", "")).rstrip("/") for op in ops}
    out: set[str] = set()
    for op in ops:
        method = str(getattr(op, "method", "")).upper()
        path = str(getattr(op, "path", ""))
        if method not in _DESTRUCTIVE_METHODS or getattr(op, "path_params", ()) or "{" in path:
            continue
        base = path.rstrip("/")
        if any(t.startswith(base + "/{") for t in templates):
            continue  # a collection: POST creates its own object, which is cleaned up
        raw = getattr(op, "raw", None) or {}
        tags = raw.get("tags") if isinstance(raw, dict) else None
        text = " ".join(
            [path.replace("/", " "), str(getattr(op, "operation_id", "") or ""), str(getattr(op, "summary", "") or "")]
            + [str(t) for t in (tags if isinstance(tags, list) else [])]
        )
        words = _words(text)
        if words & GLOBAL_CONFIG_WORDS or (method in ("PUT", "PATCH") and words & GLOBAL_SCOPE_WORDS):
            out.add(f"{method} {path}")
    return frozenset(out)


# Side-effect safeguard (``safe_skip_clone_routes``): words that name a copy of a whole object (and, for a container,
# of everything below it). Path words before ``{`` segments and the operationId count; the summary does not.
CLONE_WORDS: frozenset[str] = frozenset({"duplicate", "duplicates", "copy", "copies", "clone", "clones"})


def is_clone_operation(op: object) -> bool:
    """A write that copies an object (``POST /meta/duplicate/{fooId}``, ``POST /items/{id}/clone``,
    operationId ``copyFoo``): each send leaves a new object, for a container a copy of its whole subtree, that no
    cleanup in the scan removes."""
    method = str(getattr(op, "method", "")).upper()
    if method not in _DESTRUCTIVE_METHODS:
        return False
    path = str(getattr(op, "path", ""))
    static = " ".join(seg for seg in path.split("/") if seg and not seg.startswith("{"))
    return bool(_words(f"{static} {getattr(op, 'operation_id', '') or ''}") & CLONE_WORDS)
