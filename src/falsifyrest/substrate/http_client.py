"""Authenticated HTTP transport wrapper with safety gates, budget, and ledger."""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx

from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.models import Actor, Observation, Probe
from falsifyrest.substrate.openapi import OpenAPISpec

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class ProtectedOperationError(ValueError):
    """Raised when a probe attempts to invoke a protected operation (e.g. logout)."""


class HTTPClient:
    """Single HTTP dispatch point for the entire scanner.

    Every request goes through:
      1. Deadline check
      2. Protected-operation safety gate
      3. Budget consumption
      4. Actor authentication injection
      5. Recording an ``Observation`` into ``self.ledger``
    """

    def __init__(
        self,
        *,
        base_url: str,
        actors: list[Actor],
        budget: RequestBudget,
        deadline: Deadline | None = None,
        openapi: OpenAPISpec | None = None,
        is_protected: Callable[[str, str], bool] | None = None,
        transport: httpx.BaseTransport | None = None,
        default_timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.actors: dict[str, Actor] = {actor.name: actor for actor in actors}
        self.actors.setdefault("anonymous", Actor(name="anonymous", role="anonymous", anonymous=True))
        self.budget = budget
        self.deadline = deadline or Deadline()
        self.openapi = openapi
        self._is_protected = is_protected
        self.default_timeout = default_timeout
        self.ledger: list[Observation] = []
        self._transport = transport
        self._clients: dict[str, httpx.Client] = {}
        # Per-actor anti-forgery token the server handed out in a response header (name contains csrf/xsrf).
        self._csrf: dict[str, tuple[str, str]] = {}

    def _client_for(self, actor: Actor) -> httpx.Client:
        """Return an actor-isolated httpx.Client so cookies never leak across actors."""
        key = actor.name
        client = self._clients.get(key)
        if client is None:
            client = httpx.Client(
                base_url=self.base_url,
                transport=self._transport,
                follow_redirects=False,
            )
            self._clients[key] = client
        if actor.anonymous:
            client.cookies.clear()
        return client

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
        self._clients.clear()

    def __enter__(self) -> HTTPClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _apply_auth(
        self,
        actor: Actor,
        headers: dict[str, str],
        query: dict[str, Any],
    ) -> None:
        if actor.anonymous or actor.auth is None or actor.auth.type == "none":
            return
        secret = actor.auth.resolve_secret()
        if not secret:
            raise ValueError(
                f"Missing credential for actor {actor.name!r} "
                f"(env={actor.auth.env!r}, type={actor.auth.type!r})"
            )
        auth_type = actor.auth.type.lower()
        if auth_type == "bearer":
            headers.setdefault(actor.auth.header, f"{actor.auth.prefix}{secret}")
        elif auth_type == "header":
            headers.setdefault(actor.auth.header, secret)
        elif auth_type == "cookie":
            if not actor.auth.cookie:
                raise ValueError(f"Actor {actor.name!r} uses cookie auth without cookie name")
            existing = headers.get("Cookie", "")
            pair = f"{actor.auth.cookie}={secret}"
            headers["Cookie"] = f"{existing}; {pair}" if existing else pair
        elif auth_type == "query":
            if not actor.auth.query:
                raise ValueError(f"Actor {actor.name!r} uses query auth without query param name")
            query.setdefault(actor.auth.query, secret)
        else:
            raise ValueError(f"Unsupported auth type {actor.auth.type!r} for actor {actor.name!r}")

    def _learn_csrf(self, actor: Actor, headers: Any) -> None:
        """Remember an anti-forgery token header so later state-changing requests of that actor can echo it."""
        if actor.anonymous:
            return
        for name, value in headers.items():
            low = name.lower()
            if ("csrf" in low or "xsrf" in low) and value and low.startswith("x-"):
                self._csrf[actor.name] = (low, value)
                return

    def send(self, probe: Probe) -> Observation:
        """Execute one Probe, enforce safety & budget, record and return its Observation."""
        self.deadline.check()

        actor = self.actors.get(probe.actor)
        if actor is None:
            raise KeyError(f"Unknown actor: {probe.actor!r}")

        method = probe.method.upper()
        matched_op = self.openapi.match_path(method, probe.path) if self.openapi else None
        op_key = matched_op.key if matched_op is not None else f"{method} {probe.path.split('?', 1)[0]}"

        if self._is_protected is not None and (
            self._is_protected(method, probe.path)
            or (matched_op is not None and self._is_protected(method, matched_op.path))
        ):
            raise ProtectedOperationError(f"Blocked protected operation: {op_key}")

        self.budget.consume(1, stage=_stage_for_tag(probe.tag))

        headers = dict(probe.headers)
        query = dict(probe.query)
        self._apply_auth(actor, headers, query)
        token = self._csrf.get(actor.name)
        if token is not None and method not in _SAFE_METHODS and not any(h.lower() == token[0] for h in headers):
            headers[token[0]] = token[1]

        started = time.monotonic()
        try:
            req_kwargs: dict[str, Any] = {
                "method": method,
                "url": probe.path,
                "params": query or None,
                "headers": headers or None,
                "timeout": self.deadline.http_timeout(self.default_timeout),
            }
            if probe.files is not None:
                req_kwargs["files"] = probe.files
                if isinstance(probe.body, dict):
                    req_kwargs["data"] = probe.body
            elif probe.body is not None:
                req_kwargs["json"] = probe.body
            http_client = self._client_for(actor)
            response = http_client.request(**req_kwargs)
            if actor.anonymous:
                http_client.cookies.clear()
            if response.status_code == 429 and self.budget.can_afford(1):
                retry_hdr = response.headers.get("retry-after", "")
                try:
                    wait_s = min(max(float(retry_hdr), 0.25), 1.5)
                except (ValueError, TypeError):
                    wait_s = 0.75
                remaining = self.deadline.remaining_seconds()
                if remaining is None or remaining > wait_s + 0.5:
                    time.sleep(wait_s)
                    self.budget.consume(1, stage=_stage_for_tag(probe.tag))
                    req_kwargs["timeout"] = self.deadline.http_timeout(self.default_timeout)
                    response = http_client.request(**req_kwargs)
                    if actor.anonymous:
                        http_client.cookies.clear()
            self._learn_csrf(actor, response.headers)
            elapsed_ms = (time.monotonic() - started) * 1000.0
            body_text = response.text
            content_type = response.headers.get("content-type", "")
            body_json = _try_decode_json(body_text, content_type)
            obs = Observation(
                probe=probe,
                status_code=response.status_code,
                headers={k.lower(): v for k, v in response.headers.items()},
                body_text=body_text,
                body_json=body_json,
                content_type=content_type,
                elapsed_ms=round(elapsed_ms, 2),
                operation_key=op_key,
            )
        except Exception as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            obs = Observation(
                probe=probe,
                status_code=None,
                elapsed_ms=round(elapsed_ms, 2),
                error=f"{type(exc).__name__}: {exc}",
                operation_key=op_key,
            )

        self.ledger.append(obs)
        return obs


def _stage_for_tag(tag: str) -> str:
    low = (tag or "").strip().lower()
    if not low:
        return "other"
    if low == "identity":
        return "identity"
    if low.startswith("acquisition") or low == "labsetup":
        return "acquisition"
    if low in ("function_probe", "anon_probe"):
        return "function_probe"
    if low == "cleanup":
        return "cleanup"
    if low.startswith("fixture") or low.startswith("lifecycle"):
        return "mutation_fixture"
    if "write" in low or "delete" in low or "post_action" in low or "state" in low:
        return "grid_mutation"
    return "grid_read"


def _try_decode_json(body_text: str, content_type: str) -> Any:
    stripped = body_text.strip()
    if not stripped:
        return None
    looks_json = "json" in content_type.lower() or stripped[0] in "{["
    if not looks_json:
        return None
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        return None
