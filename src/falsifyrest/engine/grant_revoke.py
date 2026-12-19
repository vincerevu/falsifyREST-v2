"""Revoke the grants a shared-parent sub-action trial made (``grid.safe_revoke_grants``).

A ``grid.shared_parent_actions`` case sends a grant-type sub-action (add a member, invite, share) on a seed object the
tester already reads. Seeds are shared by every later stage, so a grant that succeeded is undone once the trials are
measured: each trial that answered 2xx is revoked by the first route that accepts it, in this order:

1. ``DELETE <grant path>/<value>`` when the spec has that item route; the value is the grant response's id, else a
   grantee value the trial sent (``email``, ``userId``);
2. ``DELETE <grant path>`` with the trial's body, when the spec declares it;
3. a sibling sub-action of the seed whose static path words name a revocation (``REVOKE_WORDS``), with the body.

Each route is sent by the tester first (it made the grant), then by the seed's owner. The outcome per trial is
``revoked`` (a 2xx), ``failed`` (routes found, none answered 2xx) or ``no_route``.
"""
from __future__ import annotations

from contextlib import suppress
from typing import Any

from falsifyrest.grounding.routes import find_item_post_actions
from falsifyrest.grounding.value_index import name_tokens
from falsifyrest.priors.lifecycle import SHARE_GRANTEE_FIELD_WORDS
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, Resource

REVOKE_WORDS: frozenset[str] = frozenset({"revoke", "unshare", "uninvite", "remove", "unassign", "leave"})
MAX_REVOKE_VALUES = 3


def _scalar(v: Any) -> str | None:
    return str(v) if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) else None


def grant_values(response: Any, body: Any) -> list[str]:
    """Values that may name the grant: the response's ``id`` (or an ``…Id`` of a grantee), then the grantee
    values the trial sent. Order kept, duplicates dropped, at most ``MAX_REVOKE_VALUES``."""
    out: list[str] = []

    def add(v: Any) -> None:
        s = _scalar(v)
        if s is not None and s not in out:
            out.append(s)

    if isinstance(response, dict):
        add(response.get("id"))
        for k, v in response.items():
            toks = set(name_tokens(str(k)))
            if "id" in toks and toks & set(SHARE_GRANTEE_FIELD_WORDS):
                add(v)
    if isinstance(body, dict):
        for k, v in body.items():
            if set(name_tokens(str(k))) & set(SHARE_GRANTEE_FIELD_WORDS):
                for item in v if isinstance(v, list) else [v]:
                    add(item)
    return out[:MAX_REVOKE_VALUES]


def revoke_requests(openapi: Any, grant_path: str, target: Resource, response: Any, body: Any) -> list[tuple[str, str, Any]]:
    """``(method, concrete path, body)`` candidates in the order above, only routes the spec declares."""
    if openapi is None:
        return []
    out: list[tuple[str, str, Any]] = []
    base = grant_path.rstrip("/")
    for value in grant_values(response, body):
        path = f"{base}/{value}"
        if openapi.match_path("DELETE", path) is not None and "/" not in value:
            out.append(("DELETE", path, None))
    if openapi.match_path("DELETE", base) is not None or openapi.match_path("DELETE", grant_path) is not None:
        out.append(("DELETE", grant_path, body))
    for op in find_item_post_actions(openapi, target.operation_path, methods=("POST", "DELETE", "PATCH", "PUT")):
        static = {w for seg in op.path.split("/") if seg and not seg.startswith("{") for w in name_tokens(seg)}
        if static & REVOKE_WORDS:
            suffix = op.path.rstrip("/").split("/")[-1]
            out.append((op.method.upper(), f"{target.item_path.rstrip('/')}/{suffix}", body))
    return out


def revoke_trial_grants(
    runner: Any, *, owner: str, tester: str, target: Resource, trials: list[tuple[Observation, str, Any]]
) -> dict[str, Any]:
    """Revoke each 2xx grant of ``trials`` (``(treatment observation, grant path, body sent)``). Returns
    ``{"status": revoked|failed|no_route|none, "trials": [...]}``; ``none`` means no trial was granted."""
    results: list[dict[str, Any]] = []
    for obs, grant_path, body in trials:
        if not obs.is_2xx:
            continue
        reqs = revoke_requests(runner.client.openapi, grant_path, target, obs.body_json, body)
        if not reqs:
            results.append({"probe": obs.probe.probe_id, "status": "no_route"})
            continue
        done = None
        for method, path, rbody in reqs:
            for actor in dict.fromkeys((tester, owner)):
                if not runner.client.budget.can_afford(1):
                    break
                with suppress(ProtectedOperationError):
                    r = runner.client.send(
                        Probe(runner._next_id("grant_revoke"), actor, method, path, body=rbody, tag="cleanup")
                    )
                    if r.is_2xx:
                        done = {"probe": obs.probe.probe_id, "status": "revoked", "by": actor,
                                "request": f"{method} {path}", "revoke_probe": r.probe.probe_id}
                        break
            if done:
                break
        results.append(done or {"probe": obs.probe.probe_id, "status": "failed", "tried": len(reqs)})
    if not results:
        status = "none"
    elif all(r["status"] == "revoked" for r in results):
        status = "revoked"
    elif any(r["status"] == "failed" for r in results) or any(r["status"] == "revoked" for r in results):
        status = "failed"
    else:
        status = "no_route"
    return {"status": status, "trials": results}


def grant_cleanup_tags(cleanup: Any) -> tuple[str, ...]:
    """Evidence tags for a ``grant_cleanup`` result: ``grant_revoked``, ``grant_revoke_failed`` or
    ``grant_revoke_no_route``; none when no cleanup ran or no trial was granted."""
    status = cleanup.get("status") if isinstance(cleanup, dict) else None
    return {"revoked": ("grant_revoked",), "failed": ("grant_revoke_failed",), "no_route": ("grant_revoke_no_route",)}.get(
        str(status), ()
    )
