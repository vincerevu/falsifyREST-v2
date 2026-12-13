"""Minimal YAML run configuration loader and typed dataclasses."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from falsifyrest.substrate.models import Actor, AuthConfig


@dataclass(frozen=True)
class TargetConfig:
    base_url: str
    openapi: Path
    disposable: bool = False
    trace_path: Path | None = None


@dataclass(frozen=True)
class BudgetConfig:
    max_requests: int = 1500
    timeout_seconds: float | None = 1800.0


@dataclass(frozen=True)
class GridConfig:
    enable_write_delete: bool = True
    enable_state_axis: bool = True
    enable_lifecycle_revoke: bool = False
    allow_non_refusal_owner_field: bool = False
    max_cells_per_case: int = 12
    max_seeds_per_operation: int = 3
    max_write_fields: int = 4


@dataclass(frozen=True)
class GlobalOraclesConfig:
    role_lattice: bool = True
    subject_exposure: bool = True
    object_exposure: bool = True


@dataclass(frozen=True)
class PriorsConfig:
    enable_name_priors: bool = True


@dataclass(frozen=True)
class LLMConfig:
    enabled: bool = False
    provider: str = "openai-compatible"
    model: str = ""
    base_url: str = ""
    api_key_env: str | None = None
    cache_dir: Path | None = None
    max_calls: int = 32

    def resolve_api_key(self) -> str | None:
        if not self.api_key_env:
            return None
        val = os.environ.get(self.api_key_env)
        return val if val else None


@dataclass(frozen=True)
class SafetyConfig:
    protected_operations: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunConfig:
    target: TargetConfig
    output_dir: Path
    actors: tuple[Actor, ...]
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    grid: GridConfig = field(default_factory=GridConfig)
    global_oracles: GlobalOraclesConfig = field(default_factory=GlobalOraclesConfig)
    priors: PriorsConfig = field(default_factory=PriorsConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    state_reset: dict[str, Any] | str | None = None

    def effective_settings(self) -> dict[str, Any]:
        """Return the settings the scan actually used (no secrets), for the run manifest."""
        return {
            "budget": {"max_requests": self.budget.max_requests, "timeout_seconds": self.budget.timeout_seconds},
            "grid": dict(vars(self.grid)),
            "global_oracles": dict(vars(self.global_oracles)),
            "priors": dict(vars(self.priors)),
            "llm": {"enabled": self.llm.enabled, "provider": self.llm.provider, "model": self.llm.model,
                    "max_calls": self.llm.max_calls},
            "disposable": self.target.disposable,
            "protected_operations": list(self.safety.protected_operations),
        }

    def collect_secrets(self) -> list[str]:
        """Return every configured actor/LLM secret so Sanitizer can redact them."""
        secrets: list[str] = []
        for actor in self.actors:
            if actor.auth is not None:
                tok = actor.auth.resolve_secret()
                if tok:
                    secrets.append(tok)
        api_key = self.llm.resolve_api_key()
        if api_key:
            secrets.append(api_key)
        return secrets


_TOP_KEYS = frozenset(
    {"target", "output_dir", "actors", "budget", "grid", "global_oracles", "priors", "llm", "safety", "state_reset"}
)
_SECTION_KEYS: dict[str, frozenset[str]] = {
    "target": frozenset({"base_url", "openapi", "disposable", "trace_path"}),
    "budget": frozenset({"max_requests", "timeout_seconds"}),
    "grid": frozenset(GridConfig.__dataclass_fields__),
    "global_oracles": frozenset(GlobalOraclesConfig.__dataclass_fields__),
    "priors": frozenset(PriorsConfig.__dataclass_fields__),
    "llm": frozenset({"enabled", "provider", "model", "base_url", "api_key_env", "cache_dir", "max_calls"}),
    "safety": frozenset(SafetyConfig.__dataclass_fields__),
}
_ACTOR_KEYS = frozenset({"name", "auth", "role", "tenant", "anonymous"})
_AUTH_KEYS = frozenset({"type", "env", "header", "prefix", "cookie", "query", "value"})


def _reject_unknown_keys(where: str, raw: dict[str, Any], allowed: frozenset[str]) -> None:
    """Fail loudly on keys the loader would otherwise ignore, so a typo never changes a run silently."""
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValueError(f"Unknown config key(s) in '{where}': {', '.join(unknown)}; allowed: {', '.join(sorted(allowed))}")


def _validate_keys(raw: dict[str, Any]) -> None:
    _reject_unknown_keys("<root>", raw, _TOP_KEYS)
    for section, allowed in _SECTION_KEYS.items():
        value = raw.get(section)
        if isinstance(value, dict):
            _reject_unknown_keys(section, value, allowed)
    for item in raw.get("actors") or ():
        if isinstance(item, dict):
            _reject_unknown_keys(f"actors[{item.get('name', '?')}]", item, _ACTOR_KEYS)
            if isinstance(item.get("auth"), dict):
                _reject_unknown_keys(f"actors[{item.get('name', '?')}].auth", item["auth"], _AUTH_KEYS)


def _resolve_path(raw: str, base_dir: Path) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else (base_dir / p).resolve()


def _parse_actor(item: dict[str, Any]) -> Actor:
    name = str(item.get("name", "")).strip()
    if not name:
        raise ValueError("Every actor must declare a non-empty 'name'")
    auth_raw = item.get("auth")
    auth = None
    if isinstance(auth_raw, dict):
        auth = AuthConfig(
            type=str(auth_raw.get("type", "bearer")),
            env=auth_raw.get("env"),
            header=str(auth_raw.get("header", "Authorization")),
            prefix=str(auth_raw.get("prefix", "Bearer ")),
            cookie=auth_raw.get("cookie"),
            query=auth_raw.get("query"),
            static_value=auth_raw.get("value"),
        )
    role = str(item.get("role", "user"))
    anonymous = (
        bool(item.get("anonymous", False))
        or role.upper() == "ANONYMOUS"
        or (auth is None and name.lower() == "anonymous")
    )
    return Actor(
        name=name,
        role=role,
        tenant=item.get("tenant"),
        auth=auth,
        anonymous=anonymous,
    )


def load_config(path: str | Path, *, output_override: str | Path | None = None) -> RunConfig:
    """Parse a YAML config file into a validated ``RunConfig``."""
    cfg_path = Path(path).resolve()
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Config file not found: {cfg_path}")
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Config file must contain a YAML mapping: {cfg_path}")
    _validate_keys(raw)

    base_dir = cfg_path.parent
    target_raw = raw.get("target")
    if not isinstance(target_raw, dict):
        raise ValueError("Config missing required 'target' section")
    base_url = str(target_raw.get("base_url", "")).strip()
    openapi_raw = str(target_raw.get("openapi", "")).strip()
    if not base_url or not openapi_raw:
        raise ValueError("Config 'target.base_url' and 'target.openapi' are required")
    trace_raw = target_raw.get("trace_path")
    target = TargetConfig(
        base_url=base_url.rstrip("/"),
        openapi=_resolve_path(openapi_raw, base_dir),
        disposable=bool(target_raw.get("disposable", False)),
        trace_path=_resolve_path(str(trace_raw), base_dir) if trace_raw else None,
    )

    actors_raw = raw.get("actors")
    if not isinstance(actors_raw, list) or not actors_raw:
        raise ValueError("Config must declare at least one actor in 'actors'")
    actors = tuple(_parse_actor(item) for item in actors_raw if isinstance(item, dict))
    if len({a.name for a in actors}) != len(actors):
        raise ValueError("Actor names must be unique")

    out_raw = output_override if output_override is not None else raw.get("output_dir", "./output/run")
    output_dir = Path(out_raw).resolve() if isinstance(out_raw, Path) else _resolve_path(str(out_raw), base_dir)

    b_raw = raw.get("budget") or {}
    budget = BudgetConfig(
        max_requests=int(b_raw.get("max_requests", 1500)),
        timeout_seconds=float(b_raw["timeout_seconds"]) if b_raw.get("timeout_seconds") is not None else None,
    )

    g_raw = raw.get("grid") or {}
    grid = GridConfig(
        enable_write_delete=bool(g_raw.get("enable_write_delete", True)),
        enable_state_axis=bool(g_raw.get("enable_state_axis", True)),
        enable_lifecycle_revoke=bool(g_raw.get("enable_lifecycle_revoke", False)),
        allow_non_refusal_owner_field=bool(g_raw.get("allow_non_refusal_owner_field", False)),
        max_cells_per_case=int(g_raw.get("max_cells_per_case", 12)),
        max_seeds_per_operation=int(g_raw.get("max_seeds_per_operation", 3)),
        max_write_fields=int(g_raw.get("max_write_fields", 4)),
    )

    go_raw = raw.get("global_oracles") or {}
    global_oracles = GlobalOraclesConfig(
        role_lattice=bool(go_raw.get("role_lattice", True)),
        subject_exposure=bool(go_raw.get("subject_exposure", True)),
        object_exposure=bool(go_raw.get("object_exposure", True)),
    )

    p_raw = raw.get("priors") or {}
    priors = PriorsConfig(enable_name_priors=bool(p_raw.get("enable_name_priors", True)))

    l_raw = raw.get("llm") or {}
    cache_raw = l_raw.get("cache_dir")
    llm = LLMConfig(
        enabled=bool(l_raw.get("enabled", False)),
        provider=str(l_raw.get("provider", "openai-compatible")),
        model=str(l_raw.get("model", "")),
        base_url=str(l_raw.get("base_url", "")),
        api_key_env=l_raw.get("api_key_env"),
        cache_dir=_resolve_path(str(cache_raw), base_dir) if cache_raw else None,
        max_calls=int(l_raw.get("max_calls", 32)),
    )

    s_raw = raw.get("safety") or {}
    safety = SafetyConfig(
        protected_operations=tuple(str(op) for op in (s_raw.get("protected_operations") or ())),
    )

    return RunConfig(
        target=target,
        output_dir=output_dir,
        actors=actors,
        budget=budget,
        grid=grid,
        global_oracles=global_oracles,
        priors=priors,
        llm=llm,
        safety=safety,
        state_reset=raw.get("state_reset"),
    )
