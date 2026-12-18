"""Channel discovery by object fingerprinting.

After acquisition every seed object gets a fingerprint: its id plus one or two distinctive string values (at least
six characters, not a common token, not shared with another object). The recorded response bodies in the request
ledger are then scanned for those values in the responses of *other* operations: an embedded object, a relation,
an activity feed, a search or an export that also carries the object. Each such ``(operation -> resource type)`` is
a read channel through which the same object can be fetched, and is registered through the runtime data-declared
channel mechanism (``grid.axes.DeclaredChannel``, provider ``object_fingerprint``). Passive: no requests are sent.

Prior art: BACScan (CCS 2025) and Black Widow (S&P 2021) cross-reference objects across responses the same way.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from falsifyrest.grid.axes import DECLARED_CHANNEL_PREFIX, DeclaredChannel, register_declared_channel_provider
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.lifecycle import COMMON_VALUE_TOKENS, FINGERPRINT_SKIP_FIELD_WORDS
from falsifyrest.priors.vocabulary import AUTH_FLOW_PATH_RE, NON_CHANNEL_PATH_RE
from falsifyrest.substrate.models import PRIMARY_ID_KEYS, Observation, Resource, unwrap_object
from falsifyrest.substrate.openapi import OpenAPISpec

PROVIDER_NAME = "object_fingerprint"
MIN_VALUE_LEN = 6
MAX_VALUE_LEN = 120
MAX_VALUES_PER_OBJECT = 2
MAX_CHANNELS = 24
MAX_CHANNELS_PER_TYPE = 3
MAX_SCANNED = 4000
_NAME_KEYS = ("name", "title", "label", "slug", "email", "subject", "summary", "description")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")


@dataclass(frozen=True)
class ScopedDeclaredChannel(DeclaredChannel):
    """A declared channel that carries only the object types it was observed to carry (item templates).

    The grid offers every declared channel for every resource; a feed that carries boards says nothing about a
    robot, and measuring it for one would attribute another object's access to it. ``ChannelScopedResolver`` drops
    the channel for resources of other types."""

    resource_types: frozenset[str] = frozenset()

    def applies_to(self, resource: Resource) -> bool:
        return resource.operation_path in self.resource_types


class ChannelScopedResolver:
    """Wraps the grid resolver: every call that names a ``resource`` sees only the declared channels scoped to it
    (channels without a scope, e.g. proposed by the LLM, pass through unchanged)."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def call(*args: Any, **kwargs: Any) -> Any:
            channels, resource = kwargs.get("declared_channels"), kwargs.get("resource")
            if channels and resource is not None:
                kwargs["declared_channels"] = [
                    c for c in channels if not isinstance(c, ScopedDeclaredChannel) or c.applies_to(resource)
                ]
            return attr(*args, **kwargs)

        return call


@dataclass(frozen=True)
class Fingerprint:
    template: str  # resource type: the item template
    resource_id: str
    parent_id: str | None
    own_collection: str  # collection template the type is listed under (its LISTING channel)
    values: tuple[str, ...]


@dataclass(frozen=True)
class ChannelHit:
    operation: str  # GET template of the response carrying the object
    template: str  # resource type
    kind: str  # "embedded" (a nested object with the same id and value) or "mention" (the value alone)
    path_template: str | None  # fill template for DeclaredChannel, None when the route cannot be filled from a seed
    query: tuple[tuple[str, str], ...] = ()
    reason: str = ""


@dataclass
class ChannelDiscoveryReport:
    fingerprinted: int = 0
    scanned_responses: int = 0
    by_type: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    declared: list[DeclaredChannel] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "fingerprinted_objects": self.fingerprinted,
            "scanned_responses": self.scanned_responses,
            "channels_per_type": {t: len([c for c in cs if c["registered"]]) for t, cs in sorted(self.by_type.items())},
            "by_type": {t: cs for t, cs in sorted(self.by_type.items())},
            "registered": [d.name for d in self.declared],
        }


@dataclass
class ChannelDiscoveryContext:
    """What the provider needs; ``report`` is filled in when the provider has run."""

    ledger: list[Observation]
    pool: SeedPool
    openapi: OpenAPISpec
    max_channels: int = MAX_CHANNELS
    report: ChannelDiscoveryReport | None = None


def _candidates(res: Resource) -> list[tuple[str, str]]:
    body = unwrap_object(res.body) if isinstance(res.body, dict) else None
    out: list[tuple[str, str]] = []
    for key, value in (body or {}).items():
        low = str(key).lower()
        if not isinstance(value, str) or not MIN_VALUE_LEN <= len(value.strip()) <= MAX_VALUE_LEN:
            continue
        if low in PRIMARY_ID_KEYS or low.endswith(("id", "uuid")) or any(w in low for w in FINGERPRINT_SKIP_FIELD_WORDS):
            continue
        v = value.strip()
        if v.lower() in COMMON_VALUE_TOKENS or _TIMESTAMP_RE.match(v) or v == res.resource_id:
            continue
        out.append((low, v))
    return out


def build_fingerprints(pool: SeedPool) -> list[Fingerprint]:
    """One fingerprint per seed that has at least one distinctive value; values shared by several objects are dropped."""
    per_seed = [(res, _candidates(res)) for res in pool.all_resources()]
    counts = Counter(v for _res, cands in per_seed for v in {v for _k, v in cands})
    prints: list[Fingerprint] = []
    for res, cands in per_seed:
        unique = [(k, v) for k, v in cands if counts[v] == 1]
        unique.sort(key=lambda kv: (0 if kv[0] in _NAME_KEYS else 1, -len(kv[1])))
        values = tuple(dict.fromkeys(v for _k, v in unique))[:MAX_VALUES_PER_OBJECT]
        if values:
            tpl = res.operation_path
            prints.append(Fingerprint(tpl, res.resource_id, res.parent_id, tpl.rsplit("/", 1)[0], values))
    return prints


def _walk_dicts(node: Any, depth: int = 0) -> Any:
    if depth > 8:
        return
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk_dicts(v, depth + 1)
    elif isinstance(node, list):
        for v in node[:200]:
            yield from _walk_dicts(v, depth + 1)


def _is_embedded(body_json: Any, fp: Fingerprint) -> bool:
    for node in _walk_dicts(body_json):
        ident = next((node[k] for k in PRIMARY_ID_KEYS if k in node), None)
        if ident is not None and str(ident) == fp.resource_id and any(v in node.values() for v in fp.values):
            return True
    return False


def _bind(openapi: OpenAPISpec, op_path: str, concrete: str, fp: Fingerprint) -> str | None:
    """``op_path`` with its parameters bound to the seed (``{id}`` / ``{parentId}``), None when one is unbound."""
    out = op_path
    for name, value in openapi.extract_path_params(op_path, concrete).items():
        if value == fp.resource_id:
            token = "{id}"
        elif fp.parent_id is not None and value == fp.parent_id:
            token = "{parentId}"
        else:
            return None
        out = out.replace(f"{{{name}}}", token)
    return out


def _query_is_static(obs: Observation, fps: list[Fingerprint]) -> bool:
    bound = {fp.resource_id for fp in fps} | {v for fp in fps for v in fp.values}
    return not any(str(v) in bound for v in obs.probe.query.values())


def scan_ledger(ledger: list[Observation], openapi: OpenAPISpec, fps: list[Fingerprint]) -> tuple[list[ChannelHit], int]:
    """``(hits, responses scanned)``: every operation whose response carries a fingerprinted object of another type route."""
    hits: dict[tuple[str, str, str, tuple[tuple[str, str], ...]], ChannelHit] = {}
    seen: set[tuple[str, str, tuple[tuple[str, str], ...]]] = set()
    scanned = 0
    for obs in ledger:
        if scanned >= MAX_SCANNED:
            break
        probe = obs.probe
        if probe.method != "GET" or not obs.is_2xx or not obs.body_text or obs.is_html:
            continue
        op = openapi.match_path("GET", probe.path)
        if op is None or NON_CHANNEL_PATH_RE.search(op.path) or AUTH_FLOW_PATH_RE.search(op.path):
            continue
        query = tuple(sorted((str(k), str(v)) for k, v in probe.query.items()))
        if (op.path, probe.path, query) in seen:
            continue
        seen.add((op.path, probe.path, query))
        scanned += 1
        echoed = probe.path + " " + " ".join(v for _k, v in query)
        for fp in fps:
            if op.path in (fp.template, fp.own_collection):
                continue
            found = [v for v in fp.values if v in obs.body_text and v not in echoed]
            if not found:
                continue
            kind = "embedded" if _is_embedded(obs.body_json, fp) else "mention"
            path_tpl = _bind(openapi, op.path, probe.path.split("?", 1)[0], fp)
            reason = ""
            if path_tpl is None:
                reason = "route_not_fillable_from_object"
            elif query and not _query_is_static(obs, fps):
                path_tpl, reason = None, "query_bound_to_an_object"
            key = (op.path, fp.template, path_tpl or "", query)
            prev = hits.get(key)
            if prev is None or (prev.kind == "mention" and kind == "embedded"):
                hits[key] = ChannelHit(op.path, fp.template, kind, path_tpl, query if path_tpl else (), reason)
    return list(hits.values()), scanned


def _channel_name(path_template: str, query: tuple[tuple[str, str], ...]) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "_", path_template).strip("_") or "root"
    q = "_".join(k for k, _v in query)
    return f"{DECLARED_CHANNEL_PREFIX}FP_{slug}" + (f"__{re.sub(r'[^A-Za-z0-9]+', '_', q)}" if q else "")


def discover_channels(
    ledger: list[Observation], pool: SeedPool, openapi: OpenAPISpec, *, max_channels: int = MAX_CHANNELS
) -> ChannelDiscoveryReport:
    """Fingerprint the pool, scan the ledger and pick the channels worth declaring (best evidence first)."""
    fps = build_fingerprints(pool)
    hits, scanned = scan_ledger(ledger, openapi, fps)
    report = ChannelDiscoveryReport(fingerprinted=len(fps), scanned_responses=scanned)
    per_type: Counter[str] = Counter()
    types_by_name: dict[str, set[str]] = {}
    declared: dict[str, DeclaredChannel] = {}
    ranked = sorted(hits, key=lambda h: (h.path_template is None, h.kind != "embedded", h.template, h.operation))
    by_template: dict[str, list[ChannelHit]] = {}
    for hit in ranked:
        by_template.setdefault(hit.template, []).append(hit)
    # Round-robin over the types (best channel of every type first) so the cap never starves the later types.
    order = [h for rank in range(max((len(v) for v in by_template.values()), default=0))
             for _t, v in sorted(by_template.items()) for h in v[rank:rank + 1]]
    for hit in order:
        row: dict[str, Any] = {"operation": hit.operation, "kind": hit.kind, "registered": False}
        if hit.path_template is None:
            row["reason"] = hit.reason
        elif per_type[hit.template] >= MAX_CHANNELS_PER_TYPE:
            row["reason"] = "per_type_cap"
        else:
            name = _channel_name(hit.path_template, hit.query)
            if name not in declared and len(declared) >= max_channels:
                row["reason"] = "channel_cap"
            else:
                declared.setdefault(name, DeclaredChannel(name, hit.path_template, dict(hit.query)))
                types_by_name.setdefault(name, set()).add(hit.template)
                per_type[hit.template] += 1
                row.update(registered=True, channel=name, path_template=hit.path_template)
        report.by_type.setdefault(hit.template, []).append(row)
    report.declared = [
        ScopedDeclaredChannel(d.name, d.path_template, d.query, frozenset(types_by_name[d.name]))
        for d in declared.values()
    ]
    return report


def provide_declared_channels(context: ChannelDiscoveryContext) -> list[DeclaredChannel]:
    report = discover_channels(context.ledger, context.pool, context.openapi, max_channels=context.max_channels)
    context.report = report
    return report.declared


register_declared_channel_provider(PROVIDER_NAME, provide_declared_channels)
