"""Closed vocabulary of the 4 evidence axes (Actor x Channel x State x Action) and Cell."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ActorSlot(StrEnum):
    TESTER = "TESTER"
    PEER = "PEER"
    LOWER_ROLE = "LOWER_ROLE"
    OUTSIDER = "OUTSIDER"
    ANONYMOUS = "ANONYMOUS"


class Channel(StrEnum):
    BY_ID = "BY_ID"
    LISTING = "LISTING"
    OWNER_FILTER = "OWNER_FILTER"
    PARENT_EMBED = "PARENT_EMBED"
    INCLUDE = "INCLUDE"


DECLARED_CHANNEL_PREFIX = "DECL_"


class StateChange(StrEnum):
    DEFAULT = "DEFAULT"
    ACCESS_FIELD_RESTRICT = "ACCESS_FIELD_RESTRICT"
    ACCESS_FIELD_OPEN = "ACCESS_FIELD_OPEN"
    MEMBERSHIP_REVOKED = "MEMBERSHIP_REVOKED"


class Action(StrEnum):
    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"


class CellOutcome(StrEnum):
    SHOWN = "SHOWN"
    WITHHELD = "WITHHELD"
    FOLLOWS_STATE = "FOLLOWS_STATE"
    IGNORES_STATE = "IGNORES_STATE"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class DeclaredChannel:
    """Runtime data-declared read channel (from OpenAPI links or LLM proposals)."""

    name: str  # Must start with DECL_
    path_template: str
    query: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name.startswith(DECLARED_CHANNEL_PREFIX):
            raise ValueError(f"DeclaredChannel.name must start with {DECLARED_CHANNEL_PREFIX!r}")


DeclaredChannelProvider = Callable[[Any], "list[DeclaredChannel]"]
_DECLARED_CHANNEL_PROVIDERS: dict[str, DeclaredChannelProvider] = {}


def register_declared_channel_provider(name: str, provider: DeclaredChannelProvider) -> None:
    """Register a named source of runtime data-declared read channels (re-registering a name replaces it)."""
    _DECLARED_CHANNEL_PROVIDERS[name] = provider


def declared_channels_from_providers(context: Any, only: tuple[str, ...] | None = None) -> list[DeclaredChannel]:
    """Channels of every registered provider (or those named in ``only``) for ``context``, de-duplicated by name.
    A provider that raises contributes nothing."""
    out: dict[str, DeclaredChannel] = {}
    for name, provider in _DECLARED_CHANNEL_PROVIDERS.items():
        if only is not None and name not in only:
            continue
        try:
            found = provider(context)
        except Exception:  # a broken provider must not stop the scan
            continue
        for decl in found:
            out.setdefault(decl.name, decl)
    return list(out.values())


@dataclass(frozen=True)
class LifecycleGrantPair:
    """Data-declared grant/revoke operation pair for MEMBERSHIP_REVOKED state cells."""

    grant_method: str
    grant_path: str
    revoke_method: str
    revoke_path: str
    member_field: str = "userId"
    extra_body: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Cell:
    """One coordinate on the 4-axis evidence grid."""

    actor_slot: ActorSlot
    channel: str
    state: StateChange = StateChange.DEFAULT
    action: Action = Action.READ

    def __post_init__(self) -> None:
        valid_builtin = {c.value for c in Channel}
        is_declared = self.channel.startswith(DECLARED_CHANNEL_PREFIX) and len(self.channel) > len(
            DECLARED_CHANNEL_PREFIX
        )
        if self.channel not in valid_builtin and not is_declared:
            raise ValueError(f"Channel outside grid vocabulary: {self.channel!r}")

    @property
    def name(self) -> str:
        return f"CELL:{self.actor_slot.value}:{self.channel}:{self.state.value}:{self.action.value}"

    @property
    def estimated_cost(self) -> int:
        """Estimated HTTP request cost used by Selector to prefer cheaper discriminating cells."""
        if self.state == StateChange.MEMBERSHIP_REVOKED:
            return 10
        if self.state in (StateChange.ACCESS_FIELD_RESTRICT, StateChange.ACCESS_FIELD_OPEN):
            return 8
        if self.action in (Action.WRITE, Action.DELETE):
            return 15
        return 3
