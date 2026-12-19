"""YAML run configuration: the target, its actors, safety list and state reset.

The method itself is fixed. Grid, global-oracle, prior and LLM-call settings are the defaults of the dataclasses
below and a run file cannot change them (a section that tries is rejected), so every lab, dev or held-out, runs
the same scanner. The request budget and wall-clock limit default to the values below and can only be changed on
the command line (``--max-requests``, ``--timeout-seconds``). The dataclasses stay constructible in code so unit
tests can shrink a scan.
"""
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
    # False when the spec was not published by the application (hand-written, scanned or generated): its
    # security declarations then say nothing about what the server requires.
    spec_authoritative: bool = True


@dataclass(frozen=True)
class BudgetConfig:
    max_requests: int = 20000
    timeout_seconds: float | None = 1800.0


@dataclass(frozen=True)
class GridConfig:
    enable_write_delete: bool = True
    enable_state_axis: bool = True
    enable_lifecycle_revoke: bool = True
    allow_non_refusal_owner_field: bool = True
    max_cells_per_case: int = 12
    max_seeds_per_operation: int = 3
    max_write_fields: int = 4
    # Coverage-first scheduling: scattered seed order, a breadth round (one tester on one seed of every operation)
    # before the depth rounds, and anonymous cases for operations without a seed. A YAML config turns it on
    # (``load_config``); a hand-built ``GridConfig`` keeps the depth-first schedule unless it asks for it.
    coverage_first: bool = False
    # Deeper grounding: required query parameters bound from the spec and responses, up to five nested hops, listing
    # chaining for route templates the harvest left unseeded, alternate-identifier repair for every route, child
    # collections measured as operations, and ownership-complete state synthesis. Off for a hand-built ``GridConfig``.
    deep_grounding: bool = False
    # Share of the request budget the ownership synthesis stage may spend (0 disables it).
    ownership_budget_share: float = 0.0
    # Hypothesis-directed depth: after the breadth round, the (object, tester) pairs whose outcome splits the intents
    # still alive for the object are measured first (``stages/hypothesis_scheduler.py``). Off for a hand-built
    # ``GridConfig`` (fixed rounds 0/1), on for a YAML config, so either schedule can be run for an ablation.
    hypothesis_scheduling: bool = False
    # Refusal-anchor seeking after the grid passes (``stages/anchor_seek.py``), spending at most
    # ``anchor_budget_share`` of the request budget. Off for a hand-built ``GridConfig``, on for a YAML config.
    anchor_seeking: bool = False
    anchor_budget_share: float = 0.08
    # State-complete synthesis (extra objects in reachable non-default lifecycle states, at most
    # ``ownership_max_states`` per type) and sharing-relation synthesis (objects shared with a peer). Both spend
    # the ownership budget share, so they need ``ownership_budget_share > 0``. Off for a hand-built ``GridConfig``.
    state_synthesis: bool = False
    sharing_synthesis: bool = False
    ownership_max_states: int = 2
    # Passive channel discovery: seed objects found in other operations' recorded responses become read channels.
    channel_discovery: bool = False
    # Per-mechanism switches inside deep grounding. Each is one more condition on top of ``deep_grounding`` and has
    # no effect without it; all are on, for a hand-built ``GridConfig`` and for a YAML config alike.
    # A sub-read whose JSON never names its parent passes the owner control on its content alone
    # (``EffectObserver``), with the static-content guard that belongs to it.
    sub_read_content: bool = True
    # The sub-action owner control sends the owner's own references or the declared upload, and its error repair
    # (HAL blank-attribute fill included). Deep create fixtures do not depend on it.
    deep_action_bodies: bool = True
    # User filters on listings pointed at another owner (``stage_owner_filter_reads``).
    owner_filters: bool = True
    # Authenticated testers send creates that reference the owner's record (``mutation_grid``).
    reference_creates: bool = True
    # False-positive guards for data shared by design. All off for a hand-built ``GridConfig``; ``load_config`` turns
    # on M1, M2, M3 and M5 (M4 and M6 stay off).
    # M1: the NOAUTH shared-content check compares listed ids with the ids shared in the same collection only.
    fp_ids_by_collection: bool = False
    # M2: the NOAUTH probe sends anonymous the query an authenticated caller was sent, and compares like with like.
    fp_noauth_same_query: bool = False
    # M3: a declared security requirement alone is a prior for NOAUTH; VIOLATED also needs an observed anonymous
    # refusal on a comparable read (the same collection or its item route).
    fp_noauth_observed_refusal: bool = False
    # M4: a security requirement repeated on nearly every operation (no anonymous alternative) is a generator
    # default and, for NOAUTH, a prior only.
    fp_default_security_prior: bool = False
    # M5: the object-exposure oracle skips objects whose owner copy marks them public.
    fp_skip_public_objects: bool = False
    # M6 (reference only): a read whose every refusal anchor sits on another operation's item route is SUSPECTED.
    fp_cross_route_reads_suspected: bool = False
    # Quality round. Each flag is off for a hand-built ``GridConfig`` and on in ``load_config``.
    # P1: a refusal anchors a VIOLATED grid verdict only when it is about the object the tester acted on, or about
    # a sibling whose owner copy states the same protection (same owner, same access-field values, not public);
    # otherwise the case is SUSPECTED (``ANCHOR_OBJECT_MISMATCH``).
    fp_anchor_same_object: bool = False
    # 404 rule: a not-found answer counts as a refusal in the passive object-exposure oracle and in anchor seeking
    # only when the object's existence is shown close by (another actor's 2xx read of the same path within
    # ``NOT_FOUND_PROOF_WINDOW`` requests, with no delete of it in between).
    fp_not_found_needs_existence: bool = False
    # Stage object identity: the cross-parent swap compares values only (never the child id echoed as a JSON key)
    # and skips a child id seeded under several parents (a per-parent key, not an object); the FK-injection parent
    # fallback matches a referenced id only in collections whose name fits the field.
    fp_stage_object_identity: bool = False
    # Side-effect safeguards. A singleton or global configuration operation (state-changing, no object id in the
    # path, not a create, named or tagged config/settings/admin/system/permissions/default) is never sent.
    safe_global_config: bool = False
    # A destructive association control (DELETE of a membership or link) runs only on a parent created for the
    # cell, and only after the experiment itself has (re)created the link it removes.
    safe_dedicated_fixtures: bool = False
    # Graceful deadline: at ``soft_deadline_fraction`` of the scan time no new grid case is scheduled, and the
    # post-grid stages (anchor seeking, re-adjudication, global oracles, reporting) run on what was collected.
    # A hard deadline in any stage still writes (partial) artefacts instead of discarding the run.
    graceful_deadline: bool = False
    soft_deadline_fraction: float = 0.88
    # Bind parameters from seed objects and the response-value index (``grounding/seed_binding.py``): capability-
    # token query parameters (``key``) as a read channel of the type that carries the field, a qualified path
    # identifier (``sharedViewUuid``) from the noun's field (``view.uuid``), operations whose only path parameter is
    # a seeded type's identifier outside its path chain, and required query parameters from observed values before
    # spec examples. Off for a hand-built ``GridConfig``, on for a YAML config.
    seed_value_binding: bool = False
    # Scope-widening boolean query flags (``withPartners``, ``shared``) set true as an extra read channel, and a
    # listing omission re-checked with them before it counts as an exclusion (``grounding/scope_flags.py``).
    # Off for a hand-built ``GridConfig``, on for a YAML config.
    scope_flag_channels: bool = False
    # A POST sub-action the tester was refused on the owner's fresh fixture is measured again on a seed object of
    # the same type that the tester can already read (shared or member), so the tester acts with its standing.
    # Off for a hand-built ``GridConfig``, on for a YAML config.
    shared_parent_actions: bool = False
    # Side-effect safeguards for the coverage channels above. Off for a hand-built ``GridConfig``, on in ``load_config``.
    # A copy route (``is_clone_operation``: duplicate/copy/clone in a static path word or the operationId) is never
    # bound as an orphan-route sub-action, nor measured on a shared seed: each send leaves a copy of a whole object.
    safe_skip_clone_routes: bool = False
    # After a ``shared_parent_actions`` case is recorded, each grant a trial made on the shared seed is revoked (a
    # DELETE of the grant route's item, a DELETE of the grant route with the same body, or a revoke-named sibling
    # sub-action; the tester first, then the owner), and whether that cleanup succeeded is recorded.
    safe_revoke_grants: bool = False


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
    max_calls: int = 1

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


_TOP_KEYS = frozenset({"target", "output_dir", "actors", "llm", "safety", "state_reset"})
# Sections that once tuned the method. They are fixed in code now; a run file naming one is rejected.
FIXED_SECTIONS = frozenset({"budget", "grid", "global_oracles", "priors"})
_SECTION_KEYS: dict[str, frozenset[str]] = {
    "target": frozenset({"base_url", "openapi", "disposable", "trace_path", "spec_authoritative"}),
    "llm": frozenset({"enabled", "provider", "model", "base_url", "api_key_env", "cache_dir"}),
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
    fixed = sorted(FIXED_SECTIONS & set(raw))
    if fixed:
        raise ValueError(
            f"Config section(s) {', '.join(fixed)} are fixed in code and cannot be set in a run file; "
            "change the request budget with --max-requests / --timeout-seconds"
        )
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


def load_config(
    path: str | Path,
    *,
    output_override: str | Path | None = None,
    max_requests: int | None = None,
    timeout_seconds: float | None = None,
) -> RunConfig:
    """Parse a YAML config file into a validated ``RunConfig``; only the budget can be overridden here."""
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
        spec_authoritative=bool(target_raw.get("spec_authoritative", True)),
    )

    actors_raw = raw.get("actors")
    if not isinstance(actors_raw, list) or not actors_raw:
        raise ValueError("Config must declare at least one actor in 'actors'")
    actors = tuple(_parse_actor(item) for item in actors_raw if isinstance(item, dict))
    if len({a.name for a in actors}) != len(actors):
        raise ValueError("Actor names must be unique")

    out_raw = output_override if output_override is not None else raw.get("output_dir", "./output/run")
    output_dir = Path(out_raw).resolve() if isinstance(out_raw, Path) else _resolve_path(str(out_raw), base_dir)

    default_budget = BudgetConfig()
    budget = BudgetConfig(
        max_requests=max_requests if max_requests is not None else default_budget.max_requests,
        timeout_seconds=timeout_seconds if timeout_seconds is not None else default_budget.timeout_seconds,
    )

    l_raw = raw.get("llm") or {}
    cache_raw = l_raw.get("cache_dir")
    llm = LLMConfig(
        enabled=bool(l_raw.get("enabled", False)),
        provider=str(l_raw.get("provider", "openai-compatible")),
        model=str(l_raw.get("model", "")),
        base_url=str(l_raw.get("base_url", "")),
        api_key_env=l_raw.get("api_key_env"),
        cache_dir=_resolve_path(str(cache_raw), base_dir) if cache_raw else None,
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
        llm=llm,
        safety=safety,
        grid=GridConfig(
            coverage_first=True,
            deep_grounding=True,
            ownership_budget_share=0.08,
            hypothesis_scheduling=True,
            anchor_seeking=True,
            state_synthesis=True,
            sharing_synthesis=True,
            channel_discovery=True,
            sub_read_content=False,
            deep_action_bodies=False,
            owner_filters=True,
            reference_creates=True,
            # The chosen false-positive set: M1, M2, M3, M5 on; M4 and M6 off (switch with ``dataclasses.replace``).
            fp_ids_by_collection=True,
            fp_noauth_same_query=True,
            fp_noauth_observed_refusal=True,
            fp_default_security_prior=False,
            fp_skip_public_objects=True,
            fp_cross_route_reads_suspected=False,
            # QD-22: P1 and stage-object-identity off (offline leave-one-out: each removed real findings).
            fp_anchor_same_object=False,
            fp_not_found_needs_existence=True,
            fp_stage_object_identity=False,
            safe_global_config=True,
            safe_dedicated_fixtures=True,
            graceful_deadline=True,
            seed_value_binding=True,
            scope_flag_channels=True,
            shared_parent_actions=True,
            safe_skip_clone_routes=True,
            safe_revoke_grants=True,
        ),
        state_reset=raw.get("state_reset"),
    )
