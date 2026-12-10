"""Secret and credential redaction for persisted artifacts."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, is_dataclass
from enum import Enum
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "password",
        "passwd",
        "secret",
        "client_secret",
    }
)

_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")


class Sanitizer:
    """Redacts known secrets, credential headers, and JWT/Bearer patterns before export."""

    def __init__(self, secrets: list[str] | set[str] | tuple[str, ...] = ()) -> None:
        self._secrets: list[str] = []
        for secret in secrets:
            self.register_secret(secret)

    def register_secret(self, value: str | None) -> None:
        if not isinstance(value, str):
            return
        cleaned = value.strip()
        if len(cleaned) < 6:
            return
        if cleaned not in self._secrets:
            self._secrets.append(cleaned)
            # Replace longest secrets first to avoid partial leakage.
            self._secrets.sort(key=len, reverse=True)

    def sanitize_text(self, text: str) -> str:
        result = text
        for secret in self._secrets:
            if secret in result:
                result = result.replace(secret, REDACTED)
        result = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", result)
        result = _JWT_RE.sub(REDACTED, result)
        return result

    def sanitize(self, value: Any) -> Any:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, Enum):
            return self.sanitize(value.value)
        if is_dataclass(value) and not isinstance(value, type):
            return self.sanitize(asdict(value))
        if isinstance(value, str):
            return self.sanitize_text(value)
        if isinstance(value, dict):
            sanitized: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                if key_str.lower() in _SENSITIVE_KEYS and v not in (None, ""):
                    sanitized[key_str] = REDACTED
                else:
                    sanitized[key_str] = self.sanitize(v)
            return sanitized
        if isinstance(value, (list, tuple, set)):
            return [self.sanitize(item) for item in value]
        return self.sanitize_text(str(value))

    def dumps(self, value: Any, *, indent: int = 2) -> str:
        return json.dumps(self.sanitize(value), indent=indent, ensure_ascii=False)
