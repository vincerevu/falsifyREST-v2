"""Seed owner choice from a caller-relative role field."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from falsifyrest.grounding.seed_create import pick_best_owner_entry
from falsifyrest.substrate.models import Actor, Resource

ACTORS = {
    "admin": Actor(name="admin", role="SUPER_ADMIN"),
    "maker": Actor(name="maker", role="CREATOR"),
    "reader": Actor(name="reader", role="VIEWER"),
}


class _Binder:
    client = SimpleNamespace(actors=ACTORS)

    def verify(self, name: str) -> Any:
        return SimpleNamespace(principal=f"u-{name}", server_role=None)


def _entry(actor: str, role: str | None) -> tuple[str, Resource]:
    body = {"id": "b1", "title": "Base"} | ({"project_role": role} if role else {})
    return actor, Resource("b1", actor, "/bases/{id}", "/bases/b1", "/bases", body=body)


def test_caller_relative_creator_owns_the_seed_over_admin() -> None:
    entries = [_entry("admin", "owner"), _entry("reader", "viewer"), _entry("maker", "creator")]
    assert pick_best_owner_entry(entries, _Binder()).owner == "maker"  # type: ignore[arg-type]


def test_without_a_varying_owner_value_the_first_observer_stays_owner() -> None:
    entries = [_entry("admin", None), _entry("reader", None)]
    assert pick_best_owner_entry(entries, _Binder()).owner == "admin"  # type: ignore[arg-type]
