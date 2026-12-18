"""Hypothesis-directed scheduling: spend depth on the cells that split the intents still alive for an object.

For one object and one action the scanner entertains the intents of ``grid/hypotheses.py`` (OWNER_PRIVATE,
TENANT_SHARED, ROLE_ENTITLED, FIELD_PRIVATE, PUBLIC). Each intent predicts, for a principal standing in a given
relation to the owner (anonymous; same, other or no declared tenant; lower, equal or higher role rank), whether a
default-state read or change by that principal is allowed, refused, or not predicted at all. The table
(``predict_access``) restates the existing semantics; it adds no new intent:

* OWNER_PRIVATE: every non-owner is refused.
* TENANT_SHARED: an authenticated principal outside the owner's declared tenant is refused, any other is allowed
  (``initial_hypotheses`` keeps it alive only when the tenants are not known to differ).
* ROLE_ENTITLED: like TENANT_SHARED, and a principal ranked below the owner is refused (``LOWER_ROLE`` in
  ``grid/predictions.py``).
* PUBLIC: reads only; everybody is allowed, except that an anonymous read of a route the spec declares
  authenticated, and any listing, predict nothing (as in ``grid/predictions.py``). No prediction for changes.
* FIELD_PRIVATE: the object's access field decides, so a default-state cell predicts nothing for an authenticated
  principal and refuses the anonymous one; state cells are judged by ``grid/predictions.py`` itself.

The tracker keeps, per (operation, object, owner), the intents no recorded cell contradicts. The scheduler scores a
candidate tester by how many pairs of alive intents predict different outcomes for it (``split_pairs``); a candidate
whose relation was already measured scores 0, since every alive intent then predicts the outcome already seen.
Selection is greedy and deterministic: highest score first, ties broken by the baseline order. Scores are counts,
not probabilities; no prior is calibrated.

"Hypothesis coverage" is reported per object: the initial and final alive sets, and whether it is resolved: one
consistent intent remains, or the object reached a verdict (a VIOLATED case, or every case on it SUPPORTED, REFUTED
or VIOLATED). An empty alive set (no single intent explains every observation) is reported as ``contradicted``.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from falsifyrest.grid.axes import Action, ActorSlot, Cell, CellOutcome, Channel, StateChange
from falsifyrest.grid.hypotheses import IntentHypothesis, initial_hypotheses
from falsifyrest.grid.predictions import predict, refutes
from falsifyrest.grid.primitives_support import role_rank
from falsifyrest.substrate.models import Actor, CaseResult, Verdict

ALLOW = "ALLOW"
REFUSE = "REFUSE"
_DECISIVE = frozenset({Verdict.SUPPORTED, Verdict.REFUTED, Verdict.VIOLATED})
_STATE_CELLS = frozenset({StateChange.ACCESS_FIELD_RESTRICT.value, StateChange.ACCESS_FIELD_OPEN.value})


@dataclass(frozen=True)
class Relation:
    """Where a principal stands relative to an object's owner."""

    anonymous: bool
    tenant: str  # "same" | "diff" | "none" (a tenant is undeclared on either side)
    rank: int  # -1 below the owner, 0 equal, 1 above


def relation_of(owner: Actor, actor: Actor) -> Relation:
    if actor.anonymous:
        return Relation(anonymous=True, tenant="none", rank=-1)
    if owner.tenant is not None and actor.tenant is not None:
        tenant = "same" if owner.tenant == actor.tenant else "diff"
    else:
        tenant = "none"
    a, o = role_rank(actor.role), role_rank(owner.role)
    return Relation(anonymous=False, tenant=tenant, rank=(a > o) - (a < o))


def predict_access(
    hyp: IntentHypothesis,
    rel: Relation,
    action: Action,
    *,
    spec_requires_auth: bool | None = None,
    channel: str = Channel.BY_ID.value,
) -> str | None:
    """ALLOW, REFUSE or None (no prediction) for a default-state cell of a principal in relation ``rel``."""
    if rel.anonymous:
        if hyp == IntentHypothesis.PUBLIC:
            if action != Action.READ or spec_requires_auth is True or channel != Channel.BY_ID.value:
                return None
            return ALLOW
        return REFUSE
    if hyp == IntentHypothesis.OWNER_PRIVATE:
        return REFUSE
    if hyp == IntentHypothesis.PUBLIC:
        return ALLOW if action == Action.READ and channel == Channel.BY_ID.value else None
    if hyp == IntentHypothesis.TENANT_SHARED:
        return REFUSE if rel.tenant == "diff" else ALLOW
    if hyp == IntentHypothesis.ROLE_ENTITLED:
        return REFUSE if rel.tenant == "diff" or rel.rank < 0 else ALLOW
    return None  # FIELD_PRIVATE: the access field decides


def split_pairs(predictions: list[str | None]) -> int:
    """Pairs of alive intents a cell tells apart: one predicts ALLOW, the other REFUSE."""
    return predictions.count(ALLOW) * predictions.count(REFUSE)


@dataclass
class ObjectHypotheses:
    operation: str
    resource_id: str
    owner: str
    action: Action
    spec_requires_auth: bool | None
    initial: frozenset[IntentHypothesis]
    alive: set[IntentHypothesis]
    verdicts: list[Verdict] = field(default_factory=list)
    measured_relations: set[Relation] = field(default_factory=set)

    @property
    def decided_by_verdict(self) -> bool:
        return Verdict.VIOLATED in self.verdicts or (bool(self.verdicts) and all(v in _DECISIVE for v in self.verdicts))

    @property
    def resolved(self) -> bool:
        return len(self.alive) == 1 or self.decided_by_verdict


def _parse_cell(raw: str) -> tuple[str, str, str, str, str, str] | None:
    parts = str(raw).split(":")
    if len(parts) < 6:
        return None
    slot, channel, state, action = parts[:4]
    outcome = parts[-1]
    actor = ":".join(parts[4:-1])
    return slot, channel, state, action, actor, outcome


def _is_grid_case(case: CaseResult) -> bool:
    cid = case.case_id or ""
    return cid.startswith("grid:") and not cid.startswith(("grid:discovery:", "grid:lifecycle:"))


class HypothesisTracker:
    """Alive intents per (operation, object, owner), fed with the recorded cells of every grid case."""

    def __init__(self, actors: dict[str, Actor]) -> None:
        self.actors = actors
        self.objects: dict[tuple[str, str, str], ObjectHypotheses] = {}
        self._seen: set[int] = set()

    def entry(
        self, operation: str, resource_id: str, owner: str, action: Action, spec_requires_auth: bool | None
    ) -> ObjectHypotheses | None:
        key = (operation, resource_id, owner)
        found = self.objects.get(key)
        if found is not None:
            return found
        owner_actor = self.actors.get(owner)
        if owner_actor is None:
            return None
        initial: set[IntentHypothesis] = set()
        for actor in self.actors.values():
            if actor.name != owner:
                initial |= initial_hypotheses(owner_actor, actor, spec_requires_auth=spec_requires_auth, action=action)
        created = ObjectHypotheses(
            operation=operation,
            resource_id=resource_id,
            owner=owner,
            action=action,
            spec_requires_auth=spec_requires_auth,
            initial=frozenset(initial),
            alive=set(initial),
        )
        self.objects[key] = created
        return created

    def observe(self, cases: list[CaseResult]) -> None:
        """Update alive intents from cases not seen before (pure: no request)."""
        for case in cases:
            if id(case) in self._seen:
                continue
            self._seen.add(id(case))
            self._observe_case(case)

    def _observe_case(self, case: CaseResult) -> None:
        if not _is_grid_case(case) or not case.owner or case.owner not in self.actors:
            return
        m = case.measurements or {}
        try:
            action = Action(m.get("action", "READ"))
        except ValueError:
            return
        entry = self.entry(case.operation, case.resource_id or "", case.owner, action, m.get("spec_requires_auth"))
        if entry is None:
            return
        entry.verdicts.append(case.verdict)
        owner = self.actors[case.owner]
        for raw in m.get("cells") or ():
            parsed = _parse_cell(raw)
            if parsed is None:
                continue
            slot, channel, state, cell_action, actor_name, outcome = parsed
            actor = self.actors.get(actor_name)
            if actor is None or actor_name == case.owner:
                continue
            if state in _STATE_CELLS:
                self._observe_state_cell(entry, slot, state, outcome)
                continue
            if state != StateChange.DEFAULT.value or outcome not in (CellOutcome.SHOWN.value, CellOutcome.WITHHELD.value):
                continue
            listing = channel == Channel.LISTING.value
            if not (channel == Channel.BY_ID.value and cell_action == action.value) and not (
                listing and action == Action.READ
            ):
                continue
            rel = relation_of(owner, actor)
            if channel == Channel.BY_ID.value:
                entry.measured_relations.add(rel)
            seen = ALLOW if outcome == CellOutcome.SHOWN.value else REFUSE
            for hyp in list(entry.alive):
                expected = predict_access(
                    hyp, rel, action, spec_requires_auth=entry.spec_requires_auth, channel=channel
                )
                if expected is not None and expected != seen:
                    entry.alive.discard(hyp)

    @staticmethod
    def _observe_state_cell(entry: ObjectHypotheses, slot: str, state: str, outcome: str) -> None:
        try:
            cell = Cell(actor_slot=ActorSlot(slot), channel=Channel.BY_ID.value, state=StateChange(state),
                        action=Action.READ)
            observed = CellOutcome(outcome)
        except ValueError:
            return
        for hyp in list(entry.alive):
            if refutes(predict(cell, hyp, spec_requires_auth=entry.spec_requires_auth), observed):
                entry.alive.discard(hyp)

    def score(
        self,
        *,
        operation: str,
        resource_id: str,
        owner: str,
        action: Action,
        actor_name: str,
        spec_requires_auth: bool | None,
    ) -> int:
        """Pairs of alive intents the (actor, BY_ID, DEFAULT, action) cell on this object would tell apart."""
        entry = self.entry(operation, resource_id, owner, action, spec_requires_auth)
        actor = self.actors.get(actor_name)
        if entry is None or actor is None or actor_name == owner:
            return 0
        rel = relation_of(self.actors[owner], actor)
        if rel in entry.measured_relations:
            return 0
        return split_pairs(
            [predict_access(h, rel, action, spec_requires_auth=entry.spec_requires_auth) for h in sorted(entry.alive)]
        )

    def summary(self) -> dict[str, Any]:
        """Hypothesis coverage: totals and per operation (initial alive, final alive, resolved)."""
        keys = ("objects", "hypotheses_initial", "hypotheses_alive", "resolved", "single_intent",
                "decided_by_verdict", "contradicted")
        per_op: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        totals: dict[str, int] = defaultdict(int)
        for entry in self.objects.values():
            if not entry.verdicts:
                continue  # scored but never measured
            row = per_op[entry.operation]
            for bucket in (row, totals):
                bucket["objects"] += 1
                bucket["hypotheses_initial"] += len(entry.initial)
                bucket["hypotheses_alive"] += len(entry.alive)
                bucket["resolved"] += int(entry.resolved)
                bucket["single_intent"] += int(len(entry.alive) == 1)
                bucket["decided_by_verdict"] += int(entry.decided_by_verdict)
                bucket["contradicted"] += int(not entry.alive)
        return {
            "definition": (
                "per (operation, object, owner): resolved when one consistent intent remains or the object reached a "
                "verdict (a VIOLATED case, or every case SUPPORTED/REFUTED/VIOLATED)"
            ),
            "totals": {k: totals.get(k, 0) for k in keys},
            "per_operation": {op: {k: row.get(k, 0) for k in keys} for op, row in sorted(per_op.items())},
        }


def hypothesis_coverage(cases: list[CaseResult], actors: dict[str, Actor]) -> dict[str, Any]:
    """Hypothesis coverage of a finished scan, from its case records alone."""
    tracker = HypothesisTracker(actors)
    tracker.observe(cases)
    return tracker.summary()


def pick_directed(candidates: list[tuple[str, int]]) -> str | None:
    """Highest-scoring candidate with a positive score; ties keep the given (baseline) order."""
    best: tuple[int, int, str] | None = None
    for idx, (name, score) in enumerate(candidates):
        if score <= 0:
            continue
        key = (-score, idx, name)
        if best is None or key < best:
            best = key
    return best[2] if best is not None else None
