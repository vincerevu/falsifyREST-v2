"""Indexed pool of verified real resources, container IDs, and observed field values."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from falsifyrest.substrate.models import Resource

_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")


def normalize_stem(raw: str) -> str:
    """Normalize a path segment or parameter name to a singular lowercase stem.

    Examples: ``'/v1/projects/' -> 'project'``, ``'projectId' -> 'project'``,
    ``'model_id' -> 'model'``, ``'categories' -> 'category'``.
    """
    text = raw.strip().strip("/")
    if "/" in text:
        parts = [p for p in text.split("/") if p and not (p.startswith("{") and p.endswith("}"))]
        text = parts[-1] if parts else ""
    if not text:
        return ""
    snake = _CAMEL_SPLIT_RE.sub(r"\1_\2", text).lower().replace("-", "_")
    for suffix in ("_ids", "_id", "_uuid", "_key"):
        if snake.endswith(suffix) and len(snake) > len(suffix):
            snake = snake[: -len(suffix)]
            break
    if snake.endswith("ies") and len(snake) > 4:
        snake = snake[:-3] + "y"
    elif snake.endswith("ses") and len(snake) > 4:
        # "-es" belongs to the plural only after a sibilant stem (addresses, aliases, statuses);
        # otherwise the singular ends in "e" (bases, cases, releases, licenses, houses).
        sibilant = snake.endswith(("sses", "iases")) or (snake.endswith("uses") and snake[-5] not in "aeiou")
        snake = snake[:-2] if sibilant else snake[:-1]
    elif snake.endswith("s") and not snake.endswith(("ss", "us", "is")) and len(snake) > 3:
        snake = snake[:-1]
    return snake.replace("_", "")


class SeedPool:
    """In-memory index of real resources, container IDs (by collection/stem), and observed field values."""

    def __init__(self) -> None:
        self._by_key: dict[tuple[str, ...], Resource] = {}
        self._order: list[tuple[str, ...]] = []
        # Lightweight resource-graph value index: collection_path -> actor -> ordered unique IDs
        self._container_ids: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        self._stem_to_paths: dict[str, list[str]] = defaultdict(list)
        # Observed scalar values per (collection_path, field_name) for valid-format mutation fallback
        self._field_values: dict[tuple[str, str], list[Any]] = defaultdict(list)
        # Observed raw sample bodies per collection_path (up to 3) for nested FK / date extraction
        self._sample_bodies: dict[str, list[dict[str, Any]]] = defaultdict(list)
        # Which identifier field addresses the records of an item route (route template -> body field), once learned.
        self.binding_fields: dict[str, str] = {}
        # Query dictionaries that made a listing answer 2xx (operation key -> query), learned by query binding.
        self.bound_queries: dict[str, dict[str, Any]] = {}
        # Synthesis tags per seed: ``state`` (lifecycle state it was put in), ``relation`` and ``shared_with``.
        self._tags: dict[tuple[str, ...], dict[str, Any]] = {}
        # Route-binding value (slug, name) -> the record's own id, for records addressed by another field than id.
        self._fk_ids: dict[str, str] = {}
        self._fk_ambiguous: set[str] = set()

    def record_fk_id(self, binding_value: str, record_id: str) -> None:
        """Remember that the record addressed by ``binding_value`` has id ``record_id`` (a value two records share
        is dropped: it names no single record)."""
        key, rid = str(binding_value).strip(), str(record_id).strip()
        if not key or not rid or key == rid or key in self._fk_ambiguous:
            return
        prev = self._fk_ids.get(key)
        if prev is not None and prev != rid:
            self._fk_ambiguous.add(key)
            del self._fk_ids[key]
            return
        self._fk_ids[key] = rid

    def fk_value(self, value: str) -> str:
        """The value a foreign-key field takes for the record ``value`` names: its id when ``value`` is the slug or
        name its route is addressed by, else ``value`` itself."""
        return self._fk_ids.get(str(value).strip(), str(value))

    def reference_id(self, value: str) -> str:
        """The id a reference field takes for the record ``value`` names. Beyond ``fk_value``: a seed addressed by
        ``value`` whose own body carries a different primary id (a slug-addressed record) is referenced by that id."""
        mapped = self.fk_value(value)
        if mapped != str(value):
            return mapped
        for key in self._order:
            if key[1] != str(value):
                continue
            body = self._by_key[key].body
            source = body.get("data") if isinstance(body, dict) and isinstance(body.get("data"), dict) else body
            if isinstance(source, dict):
                for pk in ("id", "uuid", "_id"):
                    raw = source.get(pk)
                    if isinstance(raw, (str, int)) and not isinstance(raw, bool) and str(raw).strip():
                        return str(raw).strip()
            break
        return str(value)

    def own_ids_for_stem(self, raw_name: str, actor: str, *, loose: bool = False) -> list[str]:
        """Ids ``actor`` itself created or listed in collections whose stem is ``raw_name``'s (never another actor's
        records). ``loose`` also accepts the compound stems ``ids_for_stem`` falls back to."""
        stem = normalize_stem(raw_name)
        if not stem:
            return []
        paths = list(self._stem_to_paths.get(stem, []))
        if not paths and loose and len(stem) >= 4:
            for cand_stem, cand_paths in self._stem_to_paths.items():
                if cand_stem.startswith(stem) or stem.endswith(cand_stem) or cand_stem.endswith(stem):
                    paths = list(cand_paths)
                    break
        out: list[str] = []
        for p in paths:
            for rid in self.ids_for_path(p, actor=actor):
                if rid not in out:
                    out.append(rid)
        return out

    def record_container_id(self, collection_path: str, actor: str, resource_id: str) -> None:
        """Index an observed ID from any 0-param GET collection (even without a GET /{id} item route)."""
        norm_path = collection_path.rstrip("/") or "/"
        rid = str(resource_id).strip()
        if not rid:
            return
        bucket = self._container_ids[norm_path][actor]
        if rid not in bucket:
            bucket.append(rid)
        stem = normalize_stem(norm_path)
        if stem and norm_path not in self._stem_to_paths[stem]:
            self._stem_to_paths[stem].append(norm_path)

    def restricted_ids(self) -> set[str]:
        """IDs that some actors list in a collection and other actors listing that collection do not see.

        An ID only one actor has listed is kept as restricted: nothing shows it is shared.
        """
        out: set[str] = set()
        for by_actor in self._container_ids.values():
            buckets = [set(ids) for ids in by_actor.values() if ids]
            if not buckets:
                continue
            if len(buckets) == 1:
                out |= buckets[0]
                continue
            common = set.intersection(*buckets)
            for bucket in buckets:
                out |= bucket - common
        return out

    def shared_ids(self) -> set[str]:
        """IDs every actor listing a collection sees, where at least two actors listed it, and restricted nowhere."""
        out: set[str] = set()
        for by_actor in self._container_ids.values():
            buckets = [set(ids) for ids in by_actor.values() if ids]
            if len(buckets) >= 2:
                out |= set.intersection(*buckets)
        return out - self.restricted_ids()

    def shared_ids_in(self, collection_path: str) -> set[str]:
        """IDs every actor listing ``collection_path`` sees there, where at least two actors listed it.

        IDs of other collections play no part: small integer ids recur across tables, so a per-user record elsewhere
        says nothing about this collection's records."""
        by_actor = self._container_ids.get(collection_path.rstrip("/") or "/")
        buckets = [set(ids) for ids in (by_actor or {}).values() if ids]
        return set.intersection(*buckets) if len(buckets) >= 2 else set()

    def _index_body_fields(self, collection_path: str, body: Any) -> None:
        if not collection_path or not isinstance(body, dict):
            return
        source = body.get("data") if isinstance(body.get("data"), dict) else body
        if not isinstance(source, dict):
            return
        norm_path = collection_path.rstrip("/") or "/"
        if len(self._sample_bodies[norm_path]) < 3:
            self._sample_bodies[norm_path].append(dict(source))
        for k, v in source.items():
            if isinstance(v, (str, int, float, bool)) and v is not None:
                vals = self._field_values[(norm_path, k)]
                if v not in vals and len(vals) < 12:
                    vals.append(v)
            elif isinstance(v, dict):
                # Capture wrapped scalar dates (e.g. {"date": "2026-01-01", "formatted": "..."})
                for sub_k in ("date", "datetime", "value"):
                    sv = v.get(sub_k)
                    if isinstance(sv, (str, int, float)) and not isinstance(sv, bool) and str(sv).strip():
                        vals = self._field_values[(norm_path, k)]
                        if sv not in vals and len(vals) < 12:
                            vals.append(sv)
                        break

    @staticmethod
    def _key(resource: Resource) -> tuple[str, ...]:
        """A nested seed is keyed with its parent binding: the same child id under two parents is two seeds."""
        base = (resource.operation_path, resource.resource_id)
        return base + (resource.item_path,) if resource.parent_path else base

    def add(self, resource: Resource) -> None:
        key = self._key(resource)
        if key not in self._by_key:
            self._order.append(key)
        self._by_key[key] = resource
        if resource.collection_path:
            self.record_container_id(resource.collection_path, resource.owner, resource.resource_id)
            self._index_body_fields(resource.collection_path, resource.body)

    def tag(self, resource: Resource, **tags: Any) -> None:
        """Attach synthesis tags to a seed (``state=...``, ``relation="shared"``, ``shared_with=(actor, ...)``)."""
        self._tags.setdefault(self._key(resource), {}).update(tags)

    def tags_for(self, resource: Resource) -> dict[str, Any]:
        return dict(self._tags.get(self._key(resource), {}))

    def state_of(self, resource: Resource) -> str:
        """Lifecycle state a seed was synthesised in; ``default`` for harvested and freshly created seeds."""
        return str(self._tags.get(self._key(resource), {}).get("state", "default"))

    def relation_of(self, resource: Resource, actor: str) -> str:
        """``owned`` (actor created it), ``shared`` (its owner granted the actor access) or ``foreign``."""
        if resource.owner == actor:
            return "owned"
        if actor in self._tags.get(self._key(resource), {}).get("shared_with", ()):
            return "shared"
        return "foreign"

    def replace(self, old: Resource, new: Resource) -> None:
        """Put ``new`` in the place of ``old`` (a re-addressed seed keeps its order)."""
        old_key = self._key(old)
        new_key = self._key(new)
        if old_key in self._tags and new_key not in self._tags:
            self._tags[new_key] = self._tags[old_key]
        if old_key in self._by_key and new_key not in self._by_key:
            self._order[self._order.index(old_key)] = new_key
            del self._by_key[old_key]
            self._by_key[new_key] = new
        self.add(new)

    def __len__(self) -> int:
        return len(self._order)

    def all_resources(self) -> list[Resource]:
        return [self._by_key[k] for k in self._order]

    def for_operation(self, operation_path: str) -> list[Resource]:
        return [self._by_key[k] for k in self._order if k[0] == operation_path]

    def find(self, resource_id: str, *, operation_path: str | None = None) -> Resource | None:
        if operation_path is not None:
            direct = self._by_key.get((operation_path, resource_id))
            if direct is not None:
                return direct
            return next((self._by_key[k] for k in self._order if k[0] == operation_path and k[1] == resource_id), None)
        for k in self._order:
            if k[1] == resource_id:
                return self._by_key[k]
        return None

    def find_by_item_path(self, item_path: str) -> Resource | None:
        for k in self._order:
            if self._by_key[k].item_path == item_path:
                return self._by_key[k]
        return None

    def stems(self) -> dict[str, list[str]]:
        """Return mapping ``normalized_stem -> [collection_paths]`` for all harvested collections."""
        return {stem: list(paths) for stem, paths in self._stem_to_paths.items()}

    def ids_for_path(self, collection_path: str, *, actor: str | None = None) -> list[str]:
        """Return observed IDs harvested from ``collection_path`` (preferring ``actor`` when given)."""
        norm_path = collection_path.rstrip("/") or "/"
        by_actor = self._container_ids.get(norm_path)
        if not by_actor:
            return []
        if actor is not None:
            own = by_actor.get(actor)
            if own:
                return list(own)
            return []
        merged: list[str] = []
        for ids in by_actor.values():
            for rid in ids:
                if rid not in merged:
                    merged.append(rid)
        return merged

    def ids_for_stem(self, raw_name: str, *, actor: str | None = None) -> list[str]:
        """Return observed IDs whose collection stem matches ``raw_name`` (exact or suffix match)."""
        stem = normalize_stem(raw_name)
        if not stem:
            return []
        paths = self._stem_to_paths.get(stem, [])
        if not paths:
            # Fallback: suffix match (e.g. 'status' -> 'statuslabel', 'parent_project' -> 'project')
            for cand_stem, cand_paths in self._stem_to_paths.items():
                if len(stem) >= 4 and (cand_stem.startswith(stem) or stem.endswith(cand_stem) or cand_stem.endswith(stem)):
                    paths = cand_paths
                    break
        out: list[str] = []
        for p in paths:
            for rid in self.ids_for_path(p, actor=actor):
                if rid not in out:
                    out.append(rid)
        return out

    def refs_for_stem(self, raw_name: str, *, actor: str | None = None) -> list[tuple[str, str]]:
        """``(collection_path, id)`` pairs for a field or link name (``project`` -> ``/projects``, ``6``)."""
        stem = normalize_stem(raw_name)
        if not stem:
            return []
        paths = list(self._stem_to_paths.get(stem, []))
        if not paths and len(stem) >= 4:
            for cand_stem, cand_paths in self._stem_to_paths.items():
                if cand_stem.startswith(stem) or cand_stem.endswith(stem) or stem.endswith(cand_stem):
                    paths = list(cand_paths)
                    break
        # A flat top-level collection is the canonical target of a link; nested ones need their parent binding.
        paths.sort(key=lambda p: p.count("{") + p.count("/"))
        out: list[tuple[str, str]] = []
        for p in paths:
            if "{" in p:
                continue
            for rid in self.ids_for_path(p, actor=actor) or self.ids_for_path(p):
                out.append((p, rid))
        return out

    def has_stem(self, raw_name: str) -> bool:
        """True when some harvested collection matches ``raw_name`` (exact stem or a compound ending in it)."""
        stem = normalize_stem(raw_name)
        if not stem:
            return False
        if stem in self._stem_to_paths:
            return True
        return len(stem) >= 4 and any(c.endswith(stem) or c.startswith(stem) for c in self._stem_to_paths)

    def observed_field_values(self, collection_path: str, field_name: str) -> list[Any]:
        """Return distinct scalar values observed for ``field_name`` in ``collection_path``."""
        norm_path = collection_path.rstrip("/") or "/"
        return list(self._field_values.get((norm_path, field_name), ()))

    def observed_values_matching_param(self, collection_path: str, param_name: str, *, limit: int = 2) -> list[str]:
        """Return observed scalar string values on ``collection_path`` matching ``param_name`` or its tail token."""
        norm_path = collection_path.rstrip("/") or "/"
        target_low = param_name.lower()
        tail_token = target_low.split("_")[-1]
        out: list[str] = []
        for (cpath, fname), vals in self._field_values.items():
            if cpath != norm_path:
                continue
            fl = fname.lower()
            if fl == target_low or (len(tail_token) >= 3 and (fl.endswith(f"_{tail_token}") or fl == tail_token)):
                for v in vals:
                    if isinstance(v, str) and v.strip() and "/" not in v and len(v.strip()) <= 40:
                        s = v.strip()
                        if s not in out:
                            out.append(s)
                            if len(out) >= limit:
                                return out
        return out

    def nested_field_id(self, collection_path: str, fk_field: str) -> str | None:
        """Extract a real ID from nested objects inside observed bodies of ``collection_path`` (e.g. ``asset_id`` -> ``body['asset']['id']``)."""
        norm_path = collection_path.rstrip("/") or "/"
        stem = normalize_stem(fk_field)
        if not stem:
            return None
        for body in self._sample_bodies.get(norm_path, ()):
            for k, v in body.items():
                if not isinstance(v, dict):
                    continue
                k_stem = normalize_stem(k)
                if k_stem == stem or (len(stem) >= 4 and (k_stem.startswith(stem) or stem.endswith(k_stem))):
                    for pk in ("id", "uuid", "_id"):
                        raw = v.get(pk)
                        if isinstance(raw, (str, int)) and not isinstance(raw, bool) and str(raw).strip():
                            return str(raw).strip()
        return None
