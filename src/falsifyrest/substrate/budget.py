"""Request budget and wall-clock deadline enforcement."""
from __future__ import annotations

import time
from dataclasses import dataclass, field


class BudgetExhaustedError(RuntimeError):
    """Raised when an operation attempts to exceed the configured request budget."""


class DeadlineExpiredError(RuntimeError):
    """Raised when the scan exceeds its wall-clock time limit."""


class SoftDeadlineReached(DeadlineExpiredError):
    """Raised by a ``SoftDeadline`` once its soft limit is reached: no new grid case is started after it."""


@dataclass
class RequestBudget:
    """Simple monotonic HTTP request counter with hard ceiling and per-stage accounting."""

    limit: int
    used: int = 0
    by_stage: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.limit < 0:
            raise ValueError(f"RequestBudget.limit must be >= 0, got {self.limit}")

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)

    def can_afford(self, count: int = 1) -> bool:
        if count < 0:
            raise ValueError(f"count must be >= 0, got {count}")
        return self.used + count <= self.limit

    def consume(self, count: int = 1, *, stage: str | None = None) -> None:
        if count < 0:
            raise ValueError(f"count must be >= 0, got {count}")
        if not self.can_afford(count):
            raise BudgetExhaustedError(
                f"Request budget exhausted: used={self.used}, requested={count}, limit={self.limit}"
            )
        self.used += count
        if stage:
            self.by_stage[stage] = self.by_stage.get(stage, 0) + count

    def summary(self) -> dict[str, int | dict[str, int]]:
        out: dict[str, int | dict[str, int]] = {
            "limit": self.limit,
            "used": self.used,
            "remaining": self.remaining,
        }
        if self.by_stage:
            out["by_stage"] = dict(sorted(self.by_stage.items()))
        return out


@dataclass
class Deadline:
    """Monotonic wall-clock deadline."""

    timeout_seconds: float | None = None
    started_monotonic: float = field(default_factory=time.monotonic)

    def elapsed_seconds(self) -> float:
        return max(0.0, time.monotonic() - self.started_monotonic)

    def remaining_seconds(self) -> float | None:
        if self.timeout_seconds is None:
            return None
        return max(0.0, self.timeout_seconds - self.elapsed_seconds())

    @property
    def expired(self) -> bool:
        rem = self.remaining_seconds()
        return rem is not None and rem <= 0.0

    def check(self) -> None:
        if self.expired:
            raise DeadlineExpiredError(
                f"Scan deadline expired after {self.elapsed_seconds():.1f}s "
                f"(limit={self.timeout_seconds}s)"
            )

    def http_timeout(self, default: float = 10.0) -> float:
        rem = self.remaining_seconds()
        if rem is None:
            return default
        if rem <= 0.0:
            raise DeadlineExpiredError("Scan deadline expired before HTTP dispatch")
        return min(default, max(0.1, rem))

    def summary(self) -> dict[str, float | bool | None]:
        rem = self.remaining_seconds()
        return {
            "timeout_seconds": self.timeout_seconds,
            "elapsed_seconds": round(self.elapsed_seconds(), 3),
            "remaining_seconds": round(rem, 3) if rem is not None else None,
            "expired": self.expired,
        }


@dataclass
class SoftDeadline(Deadline):
    """The scan deadline as the grid stages see it: ``check`` stops them at ``soft_seconds``, while
    ``timeout_seconds`` stays the hard limit, so every time share computed from it is unchanged. It shares the
    hard deadline's start, so both measure the same clock."""

    soft_seconds: float | None = None

    @classmethod
    def of(cls, hard: Deadline, fraction: float) -> SoftDeadline:
        soft = hard.timeout_seconds * fraction if hard.timeout_seconds is not None else None
        return cls(timeout_seconds=hard.timeout_seconds, started_monotonic=hard.started_monotonic, soft_seconds=soft)

    @property
    def soft_reached(self) -> bool:
        return self.soft_seconds is not None and self.elapsed_seconds() >= self.soft_seconds

    def check(self) -> None:
        if self.soft_reached:
            raise SoftDeadlineReached(
                f"Soft scan deadline reached after {self.elapsed_seconds():.1f}s (soft limit={self.soft_seconds:.1f}s)"
            )
        super().check()
