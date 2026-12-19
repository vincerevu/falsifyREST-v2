"""Response-value dictionary: values seen in any response, keyed by the field name that carried them.

The index answers "what real value fits a parameter called ``X``" without knowing the API: a path or query parameter
is matched to response fields by its name, its singular stem and its ``<stem>_id`` / ``<stem>_name`` forms. It is
built from the request ledger, so it grows with every probe sent. Spec-declared values (``enum``, ``default``,
``example``) are looked up through :meth:`ValueIndex.candidates` as well.
"""
from __future__ import annotations

import re
from typing import Any

from falsifyrest.grounding.seed_pool import normalize_stem
from falsifyrest.priors.vocabulary import ID_NAME_WORDS
from falsifyrest.substrate.models import Observation
from falsifyrest.substrate.openapi import OpenAPISpec

_MAX_PER_KEY = 12
_MAX_DEPTH = 4
_MAX_LIST = 6
# Parameter names that search or filter by free text: any name-like value seen anywhere fits them.
_SEARCH_PARAM_STEMS = frozenset({"q", "query", "search", "term", "keyword", "filter", "text", "s"})
_NAME_KEYS = ("name", "username", "login", "title", "slug")


def name_tokens(name: str) -> list[str]:
    """Lower-case words of a camelCase / snake_case / kebab-case name (``withPartners`` -> ``with``, ``partners``)."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


def qualified_index_keys(param_name: str) -> list[str]:
    """Index keys of the unqualified noun of an identifier name: ``sharedViewUuid`` -> ``view_uuid``."""
    words = name_tokens(param_name)
    if len(words) < 3 or words[-1] not in ID_NAME_WORDS:
        return []
    keys: list[str] = []
    for start in range(1, len(words) - 1):
        noun = normalize_stem("_".join(words[start:-1]))
        key = f"{noun}_{words[-1]}" if noun else ""
        if key and key not in keys:
            keys.append(key)
    return keys


def _scalar_text(v: Any) -> str | None:
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        return None
    s = str(v).strip()
    if not s or "/" in s or len(s) > 80:
        return None
    return s


class ValueIndex:
    """``normalized field key -> distinct scalar values`` over every JSON body fed to :meth:`add_body`.

    ``seed_binding`` (``grid.seed_value_binding``) adds the unqualified-noun keys of a qualified identifier name
    (``sharedViewUuid`` -> ``view_uuid``) as last candidates, and tells the query binder to try observed values
    before spec examples (``grounding/query_binding.py``)."""

    def __init__(self, *, seed_binding: bool = False) -> None:
        self._values: dict[str, list[str]] = {}
        self._fed = 0
        self.seed_binding = seed_binding

    def __len__(self) -> int:
        return len(self._values)

    def _add(self, key: str, value: str) -> None:
        bucket = self._values.setdefault(key, [])
        if value not in bucket and len(bucket) < _MAX_PER_KEY:
            bucket.append(value)

    def add_body(self, body: Any, *, context: str = "") -> None:
        """Index the scalar fields of ``body`` (objects, lists of objects, nested objects up to a small depth)."""
        self._walk(body, context.lower(), 0)

    def _walk(self, obj: Any, parent_key: str, depth: int) -> None:
        if depth > _MAX_DEPTH or obj is None:
            return
        if isinstance(obj, list):
            for item in obj[:_MAX_LIST]:
                self._walk(item, parent_key, depth + 1)
            return
        if not isinstance(obj, dict):
            return
        for k, v in obj.items():
            key = str(k).lower().replace("-", "_")
            text = _scalar_text(v)
            if text is not None:
                self._add(key, text)
                if parent_key and key in ("id", "uuid", "_id", "name", "slug"):
                    self._add(f"{normalize_stem(parent_key)}_{key.lstrip('_')}", text)
            elif isinstance(v, (dict, list)):
                self._walk(v, key, depth + 1)

    def feed_ledger(self, ledger: list[Observation]) -> None:
        """Index every JSON 2xx body not seen yet (the ledger only grows)."""
        for obs in ledger[self._fed :]:
            if obs.is_2xx and obs.body_json is not None and not obs.is_html:
                self.add_body(obs.body_json, context=_context_of(obs.probe.path))
        self._fed = len(ledger)

    def values(self, key: str) -> list[str]:
        return list(self._values.get(key.lower().replace("-", "_"), ()))

    def candidates(self, param_name: str, *, limit: int = 4) -> list[str]:
        """Values likely to fit parameter ``param_name``, best match first."""
        low = param_name.lower().replace("-", "_")
        stem = normalize_stem(param_name)
        keys = [low, f"{stem}_id", f"{stem}_name", stem, f"{stem}_uuid", f"{stem}_slug", f"{stem}_key"]
        if stem in _SEARCH_PARAM_STEMS or low in _SEARCH_PARAM_STEMS:
            keys += list(_NAME_KEYS)
        if low.endswith("_name_or_id") or low.endswith("nameorid"):
            keys.insert(1, f"{normalize_stem(low.split('_name')[0])}_name")
        if self.seed_binding:
            keys += [k for k in qualified_index_keys(param_name) if k not in keys]
        out: list[str] = []
        for k in keys:
            for v in self._values.get(k, ()):
                if v not in out:
                    out.append(v)
                    if len(out) >= limit:
                        return out
        return out


def _context_of(path: str) -> str:
    """The last literal path segment of a read (``/projects/1/repositories`` -> ``repositories``)."""
    parts = [p for p in path.split("?", 1)[0].strip("/").split("/") if p and not p.isdigit()]
    return parts[-1] if parts else ""


def param_candidates(
    openapi: OpenAPISpec, op: Any, location: str, param_name: str, index: ValueIndex, *, limit: int = 4
) -> list[str]:
    """Spec-declared values first (``enum``, ``default``, ``example``), then values observed in responses."""
    out = list(openapi.declared_param_values(op, location).get(param_name, ()))
    for v in index.candidates(param_name, limit=limit):
        if v not in out:
            out.append(v)
    return out[:limit]
