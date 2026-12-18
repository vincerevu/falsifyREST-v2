"""Cross-parent swap at every parent level of a nested read (deep grounding).

For ``GET /a/{x}/b/{y}/c/{z}`` and the owner's record ``z`` under ``x``/``y``, the tester's own chain replaces the
owner's chain up to one level (``/a/{x'}/b/{y}/c/{z}``, ``/a/{x'}/b/{y'}/c/{z}``) while the record id stays. Testers
include an actor whose admin role is scoped to one parent (a project admin of project 1 acting on project 2's
record). The protocol is the 2-level swap's: the direct path is refused twice for the tester, the owner reads it,
and the swapped path shows the record twice.
"""
from __future__ import annotations

import re
from typing import Any

from falsifyrest.grid.resolver_support import is_admin_actor
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Anchor, CaseResult, Probe, Resource, ScopeEvidenceSource
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import StageProbeEvidence, adjudicate_stage_probe

_PARAM_RE = re.compile(r"\{[^}]+\}")


def _shape(template: str) -> str:
    return _PARAM_RE.sub("{}", template.rstrip("/")) or "/"


def _segments(path: str) -> list[str]:
    return [s for s in path.split("?", 1)[0].strip("/").split("/") if s]


def scoped_admin_outside(actor: Any, record_tenant: str | None) -> bool:
    """An admin role scoped to one tenant/parent other than the record's (not an instance-wide admin)."""
    return (
        is_admin_actor(actor) and actor.tenant is not None and record_tenant is not None
        and actor.tenant != record_tenant
    )


def swap_testers(actors: list[Any], child: Resource, owner_tenant: str | None, *, scoped_only: bool) -> list[Any]:
    """Non-admin actors other than the owner (unless ``scoped_only``), then parent-scoped admins of another parent."""
    tenant = child.tenant or owner_tenant
    out = [a for a in actors if a.name != child.owner and not scoped_only and not is_admin_actor(a)]
    return out + [a for a in actors if a.name != child.owner and scoped_admin_outside(a, tenant)]


def level_swaps(op_path: str, child: Resource, seeds: list[Resource], tester: str) -> list[tuple[int, Resource, str]]:
    """``(level, alt ancestor, swapped path)`` for every parent level of ``op_path``: the tester's own ancestor seed of
    that level (another actor's when the tester has none) followed by the rest of the owner's concrete path."""
    tpl = _segments(op_path)
    got = _segments(child.item_path)
    if len(got) < len(_segments(child.operation_path)) or _shape(child.operation_path) != _shape(
        "/" + "/".join(tpl[: len(_segments(child.operation_path))])
    ):
        return []
    concrete = got + tpl[len(got):]  # a sub-read of the child keeps its static tail
    params = [i for i, s in enumerate(tpl) if s.startswith("{")]
    out: list[tuple[int, Resource, str]] = []
    for level, idx in enumerate(params[:-1]):
        anc_shape = _shape("/" + "/".join(tpl[: idx + 1]))
        own_prefix = concrete[: idx + 1]
        peers = [s for s in seeds if _shape(s.operation_path) == anc_shape and _segments(s.item_path) != own_prefix]
        peers.sort(key=lambda s: (s.owner != tester, s.resource_id))
        if not peers or any("{" in seg for seg in concrete):
            continue
        alt = peers[0]
        out.append((level, alt, "/" + "/".join(_segments(alt.item_path) + concrete[idx + 1:])))
    return out


def stage_multi_level_swap(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    pool: SeedPool,
    is_identity_path: Any,
    content_shared: Any,
    non_empty: Any,
    cases: list[CaseResult],
) -> None:
    """Swap cases on reads with 3+ path parameters at every level, and on 2-parameter reads for parent-scoped admins
    (the 2-level pass covers the other testers there)."""
    seeds = pool.all_resources()
    actors = [a for a in client.actors.values() if not a.anonymous]
    for op in openapi.operations_by_method("GET"):
        if len(op.path_params) < 2 or is_identity_path(op.path):
            continue
        op_shape = _segments(_shape(op.path))
        children = [
            r for r in seeds
            if r.parent_id
            and op_shape[: len(_segments(r.operation_path))] == _segments(_shape(r.operation_path))
            and sum(1 for s in _segments(r.operation_path) if s.startswith("{")) == len(op.path_params)
        ]
        for child in children[:3]:
            deadline.check()
            owner_actor = client.actors.get(child.owner)
            testers = swap_testers(actors, child, getattr(owner_actor, "tenant", None),
                                   scoped_only=len(op.path_params) == 2)
            _swap_child(client, budget, op, child, testers, seeds, content_shared, non_empty, cases)


def _swap_child(client: HTTPClient, budget: RequestBudget, op: Any, child: Resource, testers: list[Any],
                seeds: list[Resource], content_shared: Any, non_empty: Any, cases: list[CaseResult]) -> None:
    """Every tester refused on the owner's direct path tries each level's swap (one finding per tester)."""
    tpl = _segments(op.path)
    direct = "/" + "/".join(_segments(child.item_path) + tpl[len(_segments(child.item_path)):])
    ctrl: Any = None
    for tester in testers:
        swaps = level_swaps(op.path, child, seeds, tester.name)
        if not swaps or not budget.can_afford(5):
            continue
        tag = f"{tester.name}:{child.resource_id}"
        ref1 = client.send(Probe(f"swapl_ref1:{tag}", tester.name, "GET", direct, tag="grid_read"))
        ref2 = client.send(Probe(f"swapl_ref2:{tag}", tester.name, "GET", direct, tag="grid_read"))
        if not (ref1.is_refusal and ref2.is_refusal):
            continue
        if ctrl is None:
            ctrl = client.send(Probe(f"swapl_ctrl:{child.owner}:{child.resource_id}", child.owner, "GET", direct,
                                     tag="control"))
        if not non_empty(ctrl):
            return
        refused = tuple(s for s in (ref1.status_code, ref2.status_code) if s is not None)
        for level, alt, swapped in swaps:
            if not budget.can_afford(2):
                return
            t1 = client.send(Probe(f"swapl_t1:{tag}:L{level}", tester.name, "GET", swapped, tag="grid_read"))
            t2 = client.send(Probe(f"swapl_t2:{tag}:L{level}", tester.name, "GET", swapped, tag="grid_read"))
            if all(
                non_empty(t) and content_shared(ctrl.body_json, t.body_json, anchor_id=child.resource_id)
                for t in (t1, t2)
            ):
                case = _swap_case(op, child, tester.name, level, alt, refused, (t1, t2))
                if case is not None:
                    cases.append(case)
                    break


def _swap_case(op: Any, child: Resource, tester: str, level: int, alt: Resource, refused: tuple[int, ...],
               shown: tuple[Any, Any]) -> CaseResult | None:
    anchor = Anchor(
        kind="SERVER_REFUSAL",
        source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
        operation=op.key,
        actor=tester,
        statuses=refused,
        detail=(
            f"Refused on the direct path ({refused}) but read {child.resource_id} with the parent of level "
            f"{level} swapped to {alt.resource_id}"
        ),
    )
    return adjudicate_stage_probe(
        StageProbeEvidence(
            kind="CROSS_PARENT_SWAP",
            case_id=f"swap:{op.key}:{child.resource_id}:{tester}:L{level}",
            operation=op.key,
            tester=tester,
            reproduced=True,
            owner=child.owner,
            resource_id=child.resource_id,
            anchor=anchor,
            measurements={
                "action": "READ",
                "direct_parent": child.parent_id,
                "swapped_parent": alt.resource_id,
                "swap_level": level,
                "primary_statuses": [o.status_code for o in shown if o.status_code is not None],
            },
        )
    )
