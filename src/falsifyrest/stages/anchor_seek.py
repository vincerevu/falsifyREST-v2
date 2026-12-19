"""Refusal-anchor seeking and boundary bracketing, after the grid passes.

A change or delete the tester could make but no refusal ever anchored ends SUSPECTED or UNRESOLVED. This stage asks
the server for the missing anchor on the same object: can the tester (or the anonymous caller) *read* the object it
was able to change? A read refusal of the very object a principal could change is the anchor the adjudicator already
knows (``SERVER_REFUSAL`` by that principal); the stage adds it to the case's evidence and re-runs the unchanged pure
adjudicator. Nothing here decides a verdict.

A refusal only anchors when it is genuine (``genuine_refusal``):

1. the owner got a 2xx (no error envelope) on the same concrete path;
2. the principal's refusal (401, 403 or 404) was observed at least twice and the principal never got a 2xx there;
3. a 404 counts only when the path addresses the record by its verified binding: the route's learned binding field
   (``pool.binding_fields``) when there is one, else an identifier the owner's own 2xx body carries under a primary
   id key. A 404 caused by a wrong binding is therefore never an anchor.
4. with the 404 rule on (``fp_not_found_needs_existence``), each 404/410 also needs another actor's 2xx read of the
   same path close by in the ledger with no delete in between (``not_found_existence_proven``).

Only reads are sent (owner control plus two principal reads, through the ordinary cell executor), the ledger is
consulted first so a refusal already observed costs nothing, and the stage spends at most ``budget_share`` of the
request budget. "Bracketed operations" (``bracketed_operations``) counts the operations for which both an allowed
principal and a genuinely refused one were observed.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from falsifyrest.global_oracles.object_exposure import not_found_existence_proven
from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.primitives_support import CellMeasurement
from falsifyrest.grid.resolver_support import GridEvidence
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.budget import BudgetExhaustedError, Deadline, DeadlineExpiredError, RequestBudget
from falsifyrest.substrate.models import (
    PRIMARY_ID_KEYS,
    Anchor,
    CaseResult,
    Observation,
    Resource,
    ScopeEvidenceSource,
    Verdict,
    is_soft_error_obs,
    unwrap_object,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import adjudicate_grid_evidence

REFUSAL_STATUSES = frozenset({401, 403, 404})
_READ_COST = 3  # owner control + two principal reads


@dataclass(frozen=True)
class RefusalCheck:
    genuine: bool
    reason: str
    statuses: tuple[int, ...] = ()


def _concrete(path: str) -> str:
    return path.split("?", 1)[0]


def _owner_allowed(obs: Observation) -> bool:
    return obs.is_2xx and not obs.is_html and not is_soft_error_obs(obs)


def binding_verified(
    concrete_path: str,
    *,
    owner_body: Any,
    route: str | None,
    resource_body: Any = None,
    pool: SeedPool | None = None,
) -> bool:
    """The path's last segment is the record's verified address (see the module docstring, rule 3)."""
    value = concrete_path.rstrip("/").rsplit("/", 1)[-1]
    if not value:
        return False
    binding = pool.binding_fields.get(route) if (pool is not None and route) else None
    if binding:
        for body in (unwrap_object(resource_body), unwrap_object(owner_body)):
            if body is not None and str(body.get(binding, "")).strip() == value:
                return True
        return False
    body = unwrap_object(owner_body)
    if body is None:
        return False
    return any(
        isinstance(body.get(k), (str, int)) and not isinstance(body.get(k), bool) and str(body.get(k)).strip() == value
        for k in PRIMARY_ID_KEYS
    )


def genuine_refusal(
    ledger: list[Observation],
    *,
    owner: str,
    actor: str,
    path: str,
    method: str = "GET",
    route: str | None = None,
    resource_body: Any = None,
    pool: SeedPool | None = None,
    min_repeats: int = 2,
    not_found_proof: bool = False,
) -> RefusalCheck:
    """Whether ``actor`` was genuinely refused ``method path`` (rules 1-3 of the module docstring; with
    ``not_found_proof`` also rule 4: every 404/410 had the object's existence shown close by)."""
    concrete = _concrete(path)
    same = [o for o in ledger if o.probe.method.upper() == method.upper() and _concrete(o.probe.path) == concrete]
    owner_ok = [o for o in same if o.probe.actor == owner and _owner_allowed(o)]
    if not owner_ok:
        return RefusalCheck(False, "NO_OWNER_2XX_ON_PATH")
    mine = [o for o in same if o.probe.actor == actor]
    if any(o.is_2xx for o in mine):
        return RefusalCheck(False, "ACTOR_ALSO_ALLOWED")
    refusals = [o for o in mine if o.status_code in REFUSAL_STATUSES]
    if len(refusals) < min_repeats or len(refusals) != len(mine):
        return RefusalCheck(False, "REFUSAL_NOT_REPEATED")
    statuses = tuple(int(o.status_code or 0) for o in refusals)
    if 404 in statuses and not binding_verified(
        concrete, owner_body=owner_ok[0].body_json, route=route, resource_body=resource_body, pool=pool
    ):
        return RefusalCheck(False, "NOT_FOUND_WITHOUT_VERIFIED_BINDING", statuses)
    if not_found_proof and any(s in (404, 410) for s in statuses):
        positions = {id(o): i for i, o in enumerate(ledger)}
        if not all(not_found_existence_proven(ledger, positions[id(o)]) for o in refusals if id(o) in positions):
            return RefusalCheck(False, "NOT_FOUND_EXISTENCE_UNPROVEN", statuses)
    return RefusalCheck(True, "GENUINE", statuses)


def bracketed_operations(
    ledger: list[Observation], *, actors: dict[str, Any], pool: SeedPool | None = None
) -> dict[str, Any]:
    """Operations with an allowed principal and a genuinely refused one.

    A read is judged per concrete path with ``genuine_refusal`` (another principal's 2xx there is the control). A
    change or delete runs on fresh fixtures, so no two principals share its path: it counts as refused when a
    principal got 401/403 at least twice on the operation and never a 2xx, while another principal got a 2xx.
    """
    by_op: dict[str, list[Observation]] = defaultdict(list)
    for obs in ledger:
        if obs.operation_key and obs.probe.tag not in ("identity", "cleanup") and obs.probe.actor in actors:
            by_op[obs.operation_key].append(obs)
    bracketed: list[str] = []
    for op_key, obs_list in sorted(by_op.items()):
        allowed = {o.probe.actor for o in obs_list if _owner_allowed(o)}
        if allowed and _has_genuine_refusal(op_key, obs_list, allowed, pool=pool):
            bracketed.append(op_key)
    return {"operations_observed": len(by_op), "bracketed": len(bracketed), "bracketed_operations": bracketed}


def _has_genuine_refusal(
    op_key: str, obs_list: list[Observation], allowed: set[str], *, pool: SeedPool | None
) -> bool:
    method, _, route = op_key.partition(" ")
    if method.upper() != "GET":
        for actor in sorted({o.probe.actor for o in obs_list}):
            mine = [o for o in obs_list if o.probe.actor == actor]
            hard = [o for o in mine if o.status_code in (401, 403)]
            if len(hard) >= 2 and not any(o.is_2xx for o in mine) and allowed - {actor}:
                return True
        return False
    for path in sorted({_concrete(o.probe.path) for o in obs_list}):
        on_path = [o for o in obs_list if _concrete(o.probe.path) == path]
        controls = sorted({o.probe.actor for o in on_path if _owner_allowed(o)})
        for actor in sorted({o.probe.actor for o in on_path} - set(controls)):
            for owner in controls:
                if genuine_refusal(on_path, owner=owner, actor=actor, path=path, route=route, pool=pool).genuine:
                    return True
    return False


@dataclass
class AnchorSeekReport:
    enabled: bool
    budget_cap: int = 0
    requests_spent: int = 0
    targets: int = 0
    probes: int = 0
    anchored_cases: list[str] = field(default_factory=list)
    reverdicts: dict[str, int] = field(default_factory=dict)
    rejected: dict[str, int] = field(default_factory=dict)
    stopped: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "budget_cap": self.budget_cap,
            "requests_spent": self.requests_spent,
            "targets": self.targets,
            "probes": self.probes,
            "anchored_cases": list(self.anchored_cases),
            "reverdicts": dict(sorted(self.reverdicts.items())),
            "rejected_refusals": dict(sorted(self.rejected.items())),
            "stopped": self.stopped,
        }


def anchor_targets(cases: list[CaseResult], evidence: dict[int, GridEvidence]) -> list[int]:
    """Cases left SUSPECTED/UNRESOLVED for lack of an anchor after a principal changed or deleted the object."""
    lacking = {
        "CROSS_ACTOR_EFFECT_SCOPE_UNKNOWN",
        "SAME_TENANT_SHARED_ACCESS",
        "ANONYMOUS_EFFECT_WITHOUT_SPEC_SECURITY",
    }
    out = [
        idx
        for idx, ev in evidence.items()
        if idx < len(cases)
        and cases[idx].case_id == ev.case_id
        and cases[idx].verdict in (Verdict.SUSPECTED, Verdict.UNRESOLVED)
        and cases[idx].reason in lacking
        and ev.primary_outcome == CellOutcome.SHOWN
        and ev.action in (Action.WRITE, Action.DELETE)
        and ev.resource.owner
        and ev.resource.item_path
    ]
    return sorted(out, key=lambda i: (cases[i].operation, cases[i].case_id))


class _AnchorSeeker:
    def __init__(self, *, client: Any, openapi: OpenAPISpec, pool: SeedPool | None, executor: CellExecutor,
                 budget: RequestBudget, deadline: Deadline, report: AnchorSeekReport,
                 not_found_proof: bool = False) -> None:
        self.client = client
        self.openapi = openapi
        self.pool = pool
        self.executor = executor
        self.budget = budget
        self.deadline = deadline
        self.report = report
        self.start = budget.used
        self.probed: set[tuple[str, str]] = set()
        self.not_found_proof = not_found_proof

    def _can_probe(self) -> bool:
        spent = self.budget.used - self.start
        return spent + _READ_COST <= self.report.budget_cap and self.budget.can_afford(_READ_COST)

    def _check(self, res: Resource, actor: str, route: str | None) -> RefusalCheck:
        return genuine_refusal(
            self.client.ledger, owner=res.owner, actor=actor, path=res.item_path, route=route,
            resource_body=res.body, pool=self.pool, not_found_proof=self.not_found_proof,
        )

    def read_refusal(self, res: Resource, actor: str) -> tuple[RefusalCheck, str | None]:
        """Genuine refusal of ``actor`` reading the object: from the ledger, else one controlled read."""
        read_op = self.openapi.match_path("GET", res.item_path)
        if read_op is None:
            return RefusalCheck(False, "NO_ITEM_READ_ROUTE"), None
        check = self._check(res, actor, read_op.path)
        key = (actor, _concrete(res.item_path))
        allowed_before = any(
            o.probe.actor == actor and o.probe.method == "GET" and _concrete(o.probe.path) == key[1] and o.is_2xx
            for o in self.client.ledger
        )
        if check.genuine or allowed_before or key in self.probed or not self._can_probe():
            return check, read_op.key
        self.probed.add(key)
        self.deadline.check()
        self.report.probes += 1
        cell = Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT,
                    action=Action.READ)
        self.executor.execute(cell, resource=res, actor_name=actor)
        return self._check(res, actor, read_op.path), read_op.key


def _attach(ev: GridEvidence, check: RefusalCheck, read_key: str) -> None:
    anchor = Anchor(
        kind="SERVER_REFUSAL",
        source=ScopeEvidenceSource.SERVER_REFUSAL,
        operation=read_key,
        actor=ev.tester,
        statuses=check.statuses,
        detail=f"Anchor seek: {ev.tester} refused reading the object it could {ev.action.value.lower()}",
    )
    ev.measurements.append(
        CellMeasurement(
            cell=Cell(actor_slot=ActorSlot.TESTER, channel=Channel.BY_ID.value, state=StateChange.DEFAULT,
                      action=Action.READ),
            actor=ev.tester,
            outcome=CellOutcome.WITHHELD,
            anchor=anchor,
            statuses=check.statuses,
            detail="ANCHOR_SEEK_ITEM_READ_REFUSED",
            # The read was of the case resource itself (P1 compares it with the object the primary cell acted on).
            instances=(ev.resource.item_path,) if ev.measurements and ev.measurements[0].instances else (),
        )
    )
    ev.anchors.append(anchor)


def stage_anchor_seek(
    *,
    client: Any,
    openapi: OpenAPISpec,
    pool: SeedPool | None,
    executor: CellExecutor,
    budget: RequestBudget,
    deadline: Deadline,
    cases: list[CaseResult],
    evidence: dict[int, GridEvidence],
    budget_share: float,
    not_found_proof: bool = False,
) -> AnchorSeekReport:
    """Seek a genuine read refusal for every unanchored change/delete case and re-adjudicate the case with it."""
    report = AnchorSeekReport(enabled=True, budget_cap=max(0, int(budget.limit * budget_share)))
    seeker = _AnchorSeeker(client=client, openapi=openapi, pool=pool, executor=executor, budget=budget,
                           deadline=deadline, report=report, not_found_proof=not_found_proof)
    targets = anchor_targets(cases, evidence)
    report.targets = len(targets)
    try:
        for idx in targets:
            ev = evidence[idx]
            check, read_key = seeker.read_refusal(ev.resource, ev.tester)
            if not check.genuine or read_key is None:
                report.rejected[check.reason] = report.rejected.get(check.reason, 0) + 1
                continue
            _attach(ev, check, read_key)
            before = cases[idx].verdict
            cases[idx] = adjudicate_grid_evidence(ev)
            report.anchored_cases.append(ev.case_id)
            move = f"{before.value}->{cases[idx].verdict.value}"
            report.reverdicts[move] = report.reverdicts.get(move, 0) + 1
    except BudgetExhaustedError:
        report.stopped = "BUDGET_EXHAUSTED"
    except DeadlineExpiredError:
        report.stopped = "DEADLINE_EXPIRED"
    report.requests_spent = budget.used - seeker.start
    return report
