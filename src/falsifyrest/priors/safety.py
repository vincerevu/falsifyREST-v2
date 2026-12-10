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
