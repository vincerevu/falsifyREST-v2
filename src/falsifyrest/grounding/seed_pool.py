"""Indexed pool of verified real resources, owners, parents, and operations."""
from __future__ import annotations

from falsifyrest.substrate.models import Resource


class SeedPool:
    """In-memory index of real server resources harvested during acquisition."""

    def __init__(self) -> None:
        self._by_key: dict[tuple[str, str], Resource] = {}
        self._order: list[tuple[str, str]] = []

    def add(self, resource: Resource) -> None:
        key = (resource.operation_path, resource.resource_id)
        if key not in self._by_key:
            self._order.append(key)
        self._by_key[key] = resource

    def __len__(self) -> int:
        return len(self._order)

    def all_resources(self) -> list[Resource]:
        return [self._by_key[k] for k in self._order]

    def for_operation(self, operation_path: str) -> list[Resource]:
        return [self._by_key[k] for k in self._order if k[0] == operation_path]

    def by_owner(self, owner: str) -> list[Resource]:
        return [self._by_key[k] for k in self._order if self._by_key[k].owner == owner]

    def find(self, resource_id: str, *, operation_path: str | None = None) -> Resource | None:
        if operation_path is not None:
            return self._by_key.get((operation_path, resource_id))
        for k in self._order:
            if k[1] == resource_id:
                return self._by_key[k]
        return None
