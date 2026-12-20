"""Self-identity (/me) discovery and per-actor principal verification binder."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.priors.naming import PRINCIPAL_FIELD_NAMES, ROLE_FIELD_NAMES, NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Operation, Probe
from falsifyrest.substrate.openapi import OpenAPISpec


@dataclass(frozen=True)
class ActorIdentity:
    """Verified server-side identity of one authenticated actor."""

    actor_name: str
    principal: str
    endpoint: str
    server_role: str | None = None
    unique_values: frozenset[str] = field(default_factory=frozenset)
    raw_body: dict[str, Any] = field(default_factory=dict, repr=False)


def _scalar_strings(obj: Any) -> dict[str, str]:
    """Extract top-level non-empty scalar fields (plus one nested 'user'/'data' dict if present)."""
    if not isinstance(obj, dict):
        return {}
    flat: dict[str, str] = {}
    for k, v in obj.items():
        if isinstance(v, (str, int)) and not isinstance(v, bool):
            text = str(v).strip()
            if text:
                flat[k] = text
        elif isinstance(v, dict) and k.lower() in ("user", "data", "account", "profile"):
            for nk, nv in v.items():
                if isinstance(nv, (str, int)) and not isinstance(nv, bool):
                    text = str(nv).strip()
                    if text and nk not in flat:
                        flat[nk] = text
    return flat


class IdentityBinder:
    """Discovers a self-identity endpoint and verifies actor tokens before contrasts."""

    def __init__(
        self,
        *,
        client: HTTPClient,
        openapi: OpenAPISpec,
        priors: NamePriors | None = None,
    ) -> None:
        self.client = client
        self.openapi = openapi
        self.priors = priors or NamePriors(enabled=True)
        self.endpoint: Operation | None = None
        self._cache: dict[str, ActorIdentity] = {}
        self._probe_seq = 0
        self._collision_detected = False
        self._bootstrapped = False

    def _next_id(self, actor: str) -> str:
        self._probe_seq += 1
        return f"identity:{actor}:{self._probe_seq}"

    def _candidate_operations(self) -> list[Operation]:
        zero_param_gets = [
            op
            for op in self.openapi.operations_by_method("GET")
            if not op.path_params and op.requires_auth is not False
        ]
        # Rank name-prior matches first (when enabled), keeping all other zero-param GETs as fallback.
        prior_hits = [op for op in zero_param_gets if self.priors.is_self_identity_path(op.path)]
        others = [op for op in zero_param_gets if op not in prior_hits]
        return [*prior_hits, *others]

    def _probe_identity_endpoint(
        self, op: Operation, targets: list[str]
    ) -> tuple[dict[str, Observation], dict[str, dict[str, str]]]:
        """Probe one candidate /me operation across all targets without aborting on one non-user/bot actor."""
        responses: dict[str, Observation] = {}
        scalars_by_actor: dict[str, dict[str, str]] = {}
        for actor_name in targets:
            try:
                obs = self.client.send(
                    Probe(self._next_id(actor_name), actor_name, "GET", op.path, tag="identity")
                )
            except ProtectedOperationError:
                return {}, {}
            if not obs.is_2xx or not obs.is_json or obs.is_html or not isinstance(obs.body_json, dict):
                continue
            scalars = _scalar_strings(obs.body_json)
            if not scalars:
                # A 2xx JSON object with zero top-level scalars (e.g. {"results": [...]}) is a collection wrapper, not /me.
                if not responses:
                    return {}, {}
                continue
            responses[actor_name] = obs
            scalars_by_actor[actor_name] = scalars
        return responses, scalars_by_actor

    def _populate_cache(
        self,
        op: Operation,
        responses: dict[str, Observation],
        scalars_by_actor: dict[str, dict[str, str]],
        principal_field: str,
    ) -> dict[str, ActorIdentity]:
        self.endpoint = op
        role_field = self._pick_role_field(scalars_by_actor)
        distinct_principals = {scalars[principal_field] for scalars in scalars_by_actor.values()}
        if len(scalars_by_actor) >= 2 and len(distinct_principals) < 2:
            self._collision_detected = True
        for actor_name, scalars in scalars_by_actor.items():
            principal = scalars[principal_field]
            other_values = {
                val
                for other, other_map in scalars_by_actor.items()
                if other != actor_name and other_map[principal_field] != principal
                for val in other_map.values()
            }
            unique_vals = frozenset(v for v in scalars.values() if v not in other_values and len(v) >= 4)
            server_role = scalars.get(role_field) if role_field else None
            self._cache[actor_name] = ActorIdentity(
                actor_name=actor_name,
                principal=principal,
                endpoint=op.key,
                server_role=server_role,
                unique_values=unique_vals,
                raw_body=responses[actor_name].body_json,
            )
        self._bootstrapped = True
        return dict(self._cache)

    def bootstrap(self, actor_names: list[str] | None = None) -> dict[str, ActorIdentity]:
        """Discover the self-identity route and verify authenticated actors (tolerating non-user/bot tokens)."""
        targets = actor_names or [
            name for name, actor in self.client.actors.items() if not actor.anonymous
        ]
        if not targets:
            return {}

        min_needed = min(2, len(targets))
        best: tuple[int, int, Operation, dict[str, Observation], dict[str, dict[str, str]], str] | None = None
        for op in self._candidate_operations():
            responses, scalars_by_actor = self._probe_identity_endpoint(op, targets)
            if len(scalars_by_actor) < min_needed:
                continue
            principal_field = self._pick_principal_field(scalars_by_actor)
            if principal_field is None:
                continue
            n_distinct = len({m[principal_field] for m in scalars_by_actor.values()})
            if len(targets) >= 2 and n_distinct < 2:
                continue
            if len(scalars_by_actor) == len(targets) and n_distinct == len(targets):
                return self._populate_cache(op, responses, scalars_by_actor, principal_field)
            rank = (n_distinct, len(scalars_by_actor))
            if best is None or rank > (best[0], best[1]):
                best = (n_distinct, len(scalars_by_actor), op, responses, scalars_by_actor, principal_field)
            # If a name-prior /me route already verified >= 2 distinct principals, stop probing unrelated GETs.
            if self.priors.is_self_identity_path(op.path) and n_distinct >= 2:
                break

        if best is not None:
            return self._populate_cache(best[2], best[3], best[4], best[5])

        self._bootstrapped = True
        return {}

    def _pick_principal_field(self, scalars_by_actor: dict[str, dict[str, str]]) -> str | None:
        actor_count = len(scalars_by_actor)
        common_keys = set.intersection(*(set(m.keys()) for m in scalars_by_actor.values()))
        if not common_keys:
            return None

        # Prefer a field taking pairwise-distinct values across every responding actor.
        disjoint_keys = [
            k
            for k in sorted(common_keys)
            if actor_count == 1 or len({m[k] for m in scalars_by_actor.values()}) == actor_count
        ]
        priority_order = ("id", "user_id", "userid", "principalid", "accountid", "sub", "username", "email")
        if disjoint_keys:
            if self.priors.enabled:
                by_lower = {k.lower(): k for k in disjoint_keys}
                for wanted in priority_order:
                    if wanted in by_lower:
                        return by_lower[wanted]
                preferred = [k for k in disjoint_keys if k.lower() in PRINCIPAL_FIELD_NAMES]
                if preferred:
                    return preferred[0]
            return disjoint_keys[0]

        # Alias credentials (e.g. JWT + API key of the same user) share a principal while >= 2 distinct users exist.
        if actor_count >= 2:
            varied_principal_keys = [
                k
                for k in sorted(common_keys)
                if len({m[k] for m in scalars_by_actor.values()}) >= 2
                and (k.lower() in priority_order or k.lower() in PRINCIPAL_FIELD_NAMES)
            ]
            if varied_principal_keys:
                by_lower = {k.lower(): k for k in varied_principal_keys}
                for wanted in priority_order:
                    if wanted in by_lower:
                        return by_lower[wanted]
                return varied_principal_keys[0]
        return None

    def _pick_role_field(self, scalars_by_actor: dict[str, dict[str, str]]) -> str | None:
        if not self.priors.enabled:
            return None
        common_keys = set.intersection(*(set(m.keys()) for m in scalars_by_actor.values()))
        for k in sorted(common_keys):
            if k.lower() in ROLE_FIELD_NAMES:
                return k
        return None

    def known_identity_values(self) -> set[str]:
        """Principals and unique scalar values of every identity verified so far (no requests are sent)."""
        values: set[str] = set()
        for ident in self._cache.values():
            values.add(ident.principal)
            values.update(ident.unique_values)
        return {v for v in values if v}

    def verify(self, actor_name: str, *, refresh: bool = False) -> ActorIdentity | None:
        """Return verified ``ActorIdentity`` for ``actor_name`` (or None if unverified/colliding)."""
        actor = self.client.actors.get(actor_name)
        if actor is None or actor.anonymous:
            return None
        if self._collision_detected:
            return None
        if not refresh and actor_name in self._cache:
            return self._cache[actor_name]
        if self.endpoint is None:
            if not self._bootstrapped or refresh:
                self.bootstrap()
            if self._collision_detected:
                return None
            return self._cache.get(actor_name)

        obs = self.client.send(
            Probe(self._next_id(actor_name), actor_name, "GET", self.endpoint.path, tag="identity")
        )
        if not obs.is_2xx or not isinstance(obs.body_json, dict):
            return None
        scalars = _scalar_strings(obs.body_json)
        cached = self._cache.get(actor_name)
        if cached is not None and cached.principal not in scalars.values():
            return None
        return cached

    def _has_verified_distinct_credentials(
        self, owner: str, tester: str, *, allow_with_endpoint: bool = False
    ) -> bool:
        """Fallback when an actor has no /me response: require distinct active credentials observed with 2xx."""
        if not self._bootstrapped or self._collision_detected:
            return False
        if not allow_with_endpoint and self.endpoint is not None:
            return False
        owner_actor = self.client.actors.get(owner)
        tester_actor = self.client.actors.get(tester)
        if owner_actor is None or owner_actor.anonymous or owner_actor.auth is None:
            return False
        owner_secret = owner_actor.auth.resolve_secret()
        if not owner_secret:
            return False
        owner_2xx = owner in self._cache or any(
            obs.probe.actor == owner and obs.probe.tag != "identity" and obs.is_2xx and not obs.is_html
            for obs in self.client.ledger
        )
        if not owner_2xx:
            return False
        if tester_actor is not None and tester_actor.anonymous:
            return True
        if tester_actor is None or tester_actor.auth is None:
            return False
        tester_secret = tester_actor.auth.resolve_secret()
        if not tester_secret or tester_secret == owner_secret:
            return False
        return tester in self._cache or any(
            obs.probe.actor == tester and obs.probe.tag != "identity" and obs.is_2xx and not obs.is_html
            for obs in self.client.ledger
        )

    def is_verified_pair(self, owner: str, tester: str) -> bool:
        """Verify both actors have valid, distinct server identities (anonymous tester allowed)."""
        owner_id = self.verify(owner)
        if owner_id is None:
            return self._has_verified_distinct_credentials(owner, tester, allow_with_endpoint=False)
        tester_actor = self.client.actors.get(tester)
        if tester_actor is not None and tester_actor.anonymous:
            return True
        tester_id = self.verify(tester)
        if tester_id is None:
            return self._has_verified_distinct_credentials(owner, tester, allow_with_endpoint=True)
        return owner_id.principal != tester_id.principal
