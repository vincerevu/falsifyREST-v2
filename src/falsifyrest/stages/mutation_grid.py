"""Stage 3, pass 2: write, delete and state cases on fresh fixtures."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falsifyrest.config import RunConfig
from falsifyrest.engine.fixture_payloads import ProvisionedFixture
from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.grid.axes import (
    Action,
    CellOutcome,
    DeclaredChannel,
    LifecycleGrantPair,
)
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver import GridResolver
from falsifyrest.grid.resolver_support import GridEvidence, is_admin_actor
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.routes import find_association_pairs, find_item_operation, find_item_post_actions
from falsifyrest.grounding.seed_binding import find_orphan_param_actions, is_grant_action
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.grounding.value_index import name_tokens
from falsifyrest.priors.lifecycle import DESTRUCTIVE_STATE_WORDS, STATE_ACTION_WORDS
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_clone_operation, is_protected_operation
from falsifyrest.priors.vocabulary import AUTH_FLOW_PATH_RE
from falsifyrest.stages.hypothesis_scheduler import HypothesisTracker, pick_directed
from falsifyrest.stages.selection import resolve_assoc_child_ids, split_tester_rounds
from falsifyrest.substrate.budget import BudgetExhaustedError, Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    CaseResult,
    Operation,
    Resource,
    unwrap_object,
)
from falsifyrest.substrate.openapi import OpenAPISpec, match_trailing_slash
from falsifyrest.verdict.adjudicator import (
    adjudicate_grid_evidence,
)


def stage_mutation_grid(
    *,
    config: RunConfig,
    balanced_resources: list[Resource],
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    pool: SeedPool,
    identity: IdentityBinder,
    priors: NamePriors,
    executor: CellExecutor,
    resolver: GridResolver,
    declared_channels: list[DeclaredChannel],
    lifecycle_pairs: dict[str, LifecycleGrantPair],
    cases: list[CaseResult],
    mutation_request_cap: int | None = None,
    evidence_sink: dict[int, GridEvidence] | None = None,
) -> None:
    """Stage 3 Pass 2: Multi-field WRITE/PUT, DELETE, POST sub-actions, 2-param associations, and C4 Lifecycle.

    Coverage first: the ``breadth`` round runs one tester on one seed of every operation, one field per update, before
    any operation is measured a second time; rounds 0 and 1 then add the anonymous delete, the other fields, the
    remaining testers and the lifecycle cells. A request cap therefore costs depth, not whole operations.

    With ``grid.hypothesis_scheduling`` rounds 0 and 1 are replaced by hypothesis-directed depth over the same
    (seed, tester) bundles: the bundles whose tester splits the alive intents of the seed's update or delete go first.
    """
    mp = _MutationPass(
        config=config, client=client, openapi=openapi, budget=budget, deadline=deadline, pool=pool,
        identity=identity, priors=priors, executor=executor, resolver=resolver,
        declared_channels=declared_channels, lifecycle_pairs=lifecycle_pairs, cases=cases,
        mutation_request_cap=mutation_request_cap, evidence_sink=evidence_sink,
    )
    directed = bool(getattr(config.grid, "hypothesis_scheduling", False))
    rounds: tuple[str | int, ...] = ("breadth", 0, 1) if config.grid.coverage_first else (0, 1)
    if directed:
        rounds = ("breadth",) if config.grid.coverage_first else ()
    for rnd in rounds:
        seen_ops: set[str] = set()
        for resource in balanced_resources:
            if mp.cap_reached():
                return
            if not resource.collection_path:
                continue
            if rnd == "breadth":
                if resource.operation_path in seen_ops:
                    continue
                seen_ops.add(resource.operation_path)
            plan = mp.plan(resource)
            if rnd == 0:
                mp.anonymous_delete(resource, plan)
            for tester in plan.first if rnd in ("breadth", 0) else plan.rest:
                deadline.check()
                if mp.cap_reached():
                    return
                if rnd == "breadth" and tester is not plan.first[0]:
                    break  # one tester per operation is enough for the breadth round
                mp.tester_cases(resource, plan, tester, rnd)
    if directed:
        mp.directed(balanced_resources)


@dataclass
class _MutationPlan:
    """What one seed offers the mutation pass: testers, the update fields, the delete and the sub-actions."""

    req_auth: bool | None
    first: list[Any]
    rest: list[Any]
    write_method: str | None
    write_mutations: list[dict[str, Any]]
    write_req_auth: bool | None
    del_op: Operation | None
    del_req_auth: bool | None
    post_actions: list[Operation] = field(default_factory=list)
    assoc_pairs: list[Any] = field(default_factory=list)
    ref_creates: list[tuple[Operation, str, Any]] = field(default_factory=list)


class _MutationPass:
    """The cases of the mutation pass, one (seed, tester) bundle at a time."""

    def __init__(self, *, config: RunConfig, client: HTTPClient, openapi: OpenAPISpec, budget: RequestBudget,
                 deadline: Deadline, pool: SeedPool, identity: IdentityBinder, priors: NamePriors,
                 executor: CellExecutor, resolver: GridResolver, declared_channels: list[DeclaredChannel],
                 lifecycle_pairs: dict[str, LifecycleGrantPair], cases: list[CaseResult],
                 mutation_request_cap: int | None, evidence_sink: dict[int, GridEvidence] | None) -> None:
        self.config = config
        self.client = client
        self.openapi = openapi
        self.budget = budget
        self.deadline = deadline
        self.pool = pool
        self.identity = identity
        self.priors = priors
        self.executor = executor
        self.resolver = resolver
        self.declared_channels = declared_channels
        self.lifecycle_pairs = lifecycle_pairs
        self.cases = cases
        self.mutation_request_cap = mutation_request_cap
        self.evidence_sink = evidence_sink
        self.tested: set[tuple[str, str, str] | tuple[str, str, str, str]] = set()
        self.has_anon = "anonymous" in client.actors

    def cap_reached(self) -> bool:
        return self.mutation_request_cap is not None and self.budget.used >= self.mutation_request_cap

    def _append(self, ev: GridEvidence) -> None:
        self.cases.append(adjudicate_grid_evidence(ev))
        if self.evidence_sink is not None:
            self.evidence_sink[len(self.cases) - 1] = ev

    def plan(self, resource: Resource) -> _MutationPlan:
        config, executor, protected = self.config, self.executor, self.config.safety.protected_operations
        item_op = self.openapi.get("GET", resource.operation_path)
        req_auth = item_op.requires_auth if item_op else None
        other_actors = [a for a in self.client.actors.values() if not a.anonymous and a.name != resource.owner]
        first, rest = split_tester_rounds(self.client.actors.get(resource.owner), other_actors)
        write_method, write_mutations = executor.pick_write_mutations(resource, max_fields=config.grid.max_write_fields)
        resolved_write = (
            executor.fixtures.resolve_update_op(resource.item_path, method=write_method) if write_method else None
        )
        write_op = resolved_write[2] if resolved_write is not None else None
        if (
            write_method
            and write_op is not None
            and is_protected_operation(write_method, write_op.path, explicit_protected=protected)
        ):
            write_method, write_mutations, write_op = None, [], None
        write_req_auth = write_op.requires_auth if write_op else req_auth
        resolved_del = executor.fixtures.resolve_delete_op(resource.item_path)
        del_op = resolved_del[1] if resolved_del is not None else None
        if del_op is not None and is_protected_operation("DELETE", del_op.path, explicit_protected=protected):
            del_op = None
        del_req_auth = del_op.requires_auth if del_op else req_auth
        return _MutationPlan(
            req_auth=req_auth,
            first=first,
            rest=rest,
            write_method=write_method,
            write_mutations=write_mutations,
            write_req_auth=write_req_auth,
            del_op=del_op,
            del_req_auth=del_req_auth,
            post_actions=self._post_actions(resource),
            assoc_pairs=find_association_pairs(self.openapi, resource.operation_path),
            ref_creates=self._reference_creates(resource),
        )

    def _post_actions(self, resource: Resource) -> list[Operation]:
        """The item's sub-actions; with ``grid.seed_value_binding`` also the write routes outside its path chain
        whose one parameter is its identifier (``find_orphan_param_actions``), unless protected."""
        actions = find_item_post_actions(self.openapi, resource.operation_path, priors=self.priors)
        if getattr(self.config.grid, "seed_value_binding", False):
            protected = self.config.safety.protected_operations
            known = {op.key for op in actions}
            actions += [
                op for op in find_orphan_param_actions(self.openapi, resource.operation_path, priors=self.priors)
                if op.key not in known and not is_protected_operation(op.method, op.path, explicit_protected=protected)
                and not (getattr(self.config.grid, "safe_skip_clone_routes", False) and is_clone_operation(op))
            ]
        return actions

    def _standing_seed(self, resource: Resource, tester: Any, action_op: Operation) -> Resource | None:
        """A seed of the resource's type that the tester already reads (its 2xx JSON read of the item names the id)
        and does not own, for a sub-action measured with the tester's standing (``grid.shared_parent_actions``).

        Only grant-like POST sub-actions qualify (``is_grant_action``: inviting or adding a member, sharing), and
        never one whose route names a state change or a destructive step: the action lands on a shared seed that
        later stages still read."""
        if not getattr(self.config.grid, "shared_parent_actions", False) or action_op.method.upper() != "POST":
            return None
        if getattr(tester, "anonymous", False) or is_admin_actor(tester):
            return None
        words = {w for seg in action_op.path.split("/") if seg and not seg.startswith("{") for w in name_tokens(seg)}
        if words & (STATE_ACTION_WORDS | DESTRUCTIVE_STATE_WORDS) or not is_grant_action(action_op):
            return None
        if getattr(self.config.grid, "safe_skip_clone_routes", False) and is_clone_operation(action_op):
            return None
        candidates = [resource, *self.pool.for_operation(resource.operation_path)]
        read_ok = self._tester_reads(tester.name)
        for seed in candidates:
            owner = self.client.actors.get(seed.owner)
            if (
                seed.owner == tester.name
                or owner is None
                or owner.anonymous
                or not seed.collection_path
                or seed.item_path not in read_ok
            ):
                continue
            body = read_ok[seed.item_path]
            if seed.resource_id in body:
                return seed
        return None

    def _tester_reads(self, tester_name: str) -> dict[str, str]:
        """Item paths the tester read with a 2xx JSON answer so far, with the body text of the first such read."""
        out: dict[str, str] = {}
        for obs in self.client.ledger:
            probe = obs.probe
            if (
                probe.actor == tester_name
                and probe.method == "GET"
                and obs.is_2xx
                and obs.is_json
                and not obs.is_html
                and probe.path not in out
            ):
                out[probe.path] = obs.body_text or ""
        return out

    def _reference_creates(self, resource: Resource) -> list[tuple[Operation, str, Any]]:
        """Deep grounding with ``reference_creates``: the creates whose body references this seed's collection (not
        protected, not an identity or auth-flow route)."""
        if not (
            getattr(self.config.grid, "deep_grounding", False) and getattr(self.config.grid, "reference_creates", True)
        ):
            return []
        protected = self.config.safety.protected_operations
        return [
            (op, name, value)
            for op, name, value in self.executor.fixtures.reference_creates(resource)
            if not is_protected_operation("POST", op.path, explicit_protected=protected)
            and not self.priors.is_self_identity_path(op.path)
            and not AUTH_FLOW_PATH_RE.search(op.path)
        ]

    def _open_reference_creates(
        self, resource: Resource, plan: _MutationPlan, tester_name: str
    ) -> list[tuple[tuple[str, str, str], tuple[str, str, str], Operation, str, Any]]:
        """The reference creates still to run for this (seed, tester): one case per create and tenant relation (same
        tenant, another tenant, none), so the owner's record is referenced by a peer of its tenant and by an actor
        of another; none for an owner whose own create with the reference failed."""
        owner = self.client.actors.get(resource.owner)
        tester = self.client.actors.get(tester_name)
        o_t, t_t = getattr(owner, "tenant", None), getattr(tester, "tenant", None)
        rel = "none" if o_t is None or t_t is None else ("same" if o_t == t_t else "diff")
        out: list[tuple[tuple[str, str, str], tuple[str, str, str], Operation, str, Any]] = []
        for op, name, value in plan.ref_creates:
            pair_key = ("REFCREATE", op.key, f"{resource.owner}->{tester_name}")
            rel_key = ("REFCREATE", op.key, rel)
            ctrl_key = ("REFCREATE_CONTROL_FAILED", op.key, resource.owner)
            if not any(k in self.tested for k in (pair_key, rel_key, ctrl_key)):
                out.append((pair_key, rel_key, op, name, value))
        return out

    def anonymous_delete(self, resource: Resource, plan: _MutationPlan) -> None:
        if not (self.has_anon and self.config.grid.enable_write_delete and plan.del_op is not None):
            return
        ad_key = ("DELETE_ANON", resource.operation_path, "anonymous")
        if ad_key not in self.tested and self.budget.can_afford(15):
            self.tested.add(ad_key)
            for ev in self.resolver.resolve_case(
                resource=resource,
                tester_name="anonymous",
                action=Action.DELETE,
                spec_requires_auth=plan.del_req_auth,
                declared_channels=self.declared_channels,
            ):
                self._append(ev)

    def tester_cases(self, resource: Resource, plan: _MutationPlan, tester: Any, rnd: str | int) -> None:
        """Every mutation case of one tester on one seed (one update field only in the breadth round)."""
        if self.config.grid.enable_write_delete:
            self._write_cases(resource, plan, tester, rnd)
            self._delete_case(resource, plan, tester)
            self._post_action_cases(resource, plan, tester)
            self._association_cases(resource, plan, tester)
            self._reference_create_cases(resource, plan, tester)
        self._lifecycle_case(resource, tester, rnd)

    def _write_cases(self, resource: Resource, plan: _MutationPlan, tester: Any, rnd: str | int) -> None:
        if not (plan.write_method and plan.write_mutations):
            return
        pair = f"{resource.owner}->{tester.name}"
        # Fields the owner's own update was refused for are dropped before the next tester.
        fresh_method, fresh_mutations = self.executor.pick_write_mutations(
            resource, max_fields=self.config.grid.max_write_fields, methods=(plan.write_method,)
        )
        if fresh_method == plan.write_method and fresh_mutations:
            plan.write_mutations = fresh_mutations
        write_mutations = plan.write_mutations
        for idx, changes in enumerate(write_mutations[:1] if rnd == "breadth" else write_mutations):
            field_tag = next(iter(changes.keys()), f"f{idx}")
            w_key = ("WRITE", resource.operation_path, pair, field_tag)
            if w_key in self.tested:
                continue
            if not self.budget.can_afford(15):
                raise BudgetExhaustedError("Budget exhausted before WRITE case")
            self.tested.add(w_key)
            for ev in self.resolver.resolve_case(
                resource=resource,
                tester_name=tester.name,
                action=Action.WRITE,
                spec_requires_auth=plan.write_req_auth,
                declared_channels=self.declared_channels,
                write_changes=changes,
                write_method=plan.write_method,
                case_suffix=field_tag if len(write_mutations) > 1 else "",
            ):
                self._append(ev)
        # PUT is its own handler in many frameworks: measured next to PATCH whatever PATCH showed.
        put_key = ("PUT", resource.operation_path, pair)
        if plan.write_method == "PATCH" and put_key not in self.tested:
            put_method, put_mutations = self.executor.pick_write_mutations(resource, max_fields=1, methods=("PUT",))
            if put_method == "PUT" and put_mutations and self.budget.can_afford(15):
                self.tested.add(put_key)
                put_op = self.openapi.match_path("PUT", resource.item_path)
                put_req_auth = put_op.requires_auth if put_op else plan.req_auth
                for ev in self.resolver.resolve_case(
                    resource=resource,
                    tester_name=tester.name,
                    action=Action.WRITE,
                    spec_requires_auth=put_req_auth,
                    declared_channels=self.declared_channels,
                    write_changes=put_mutations[0],
                    write_method="PUT",
                ):
                    self._append(ev)

    def _delete_case(self, resource: Resource, plan: _MutationPlan, tester: Any) -> None:
        d_key = ("DELETE", resource.operation_path, f"{resource.owner}->{tester.name}")
        if d_key in self.tested or plan.del_op is None:
            return
        if not self.budget.can_afford(15):
            raise BudgetExhaustedError("Budget exhausted before DELETE case")
        self.tested.add(d_key)
        for ev in self.resolver.resolve_case(
            resource=resource,
            tester_name=tester.name,
            action=Action.DELETE,
            spec_requires_auth=plan.del_req_auth,
            declared_channels=self.declared_channels,
        ):
            self._append(ev)

    def _post_action_cases(self, resource: Resource, plan: _MutationPlan, tester: Any) -> None:
        for act_op in plan.post_actions:
            p_key = (act_op.key, resource.operation_path, f"{resource.owner}->{tester.name}")
            if p_key in self.tested:
                continue
            if not self.budget.can_afford(15):
                raise BudgetExhaustedError("Budget exhausted before POST sub-action case")
            self.tested.add(p_key)
            pa_ev = self.resolver.resolve_post_action_case(
                resource=resource,
                tester_name=tester.name,
                action_op=act_op,
                spec_requires_auth=act_op.requires_auth,
                declared_channels=self.declared_channels,
            )
            self._append(pa_ev)
            if pa_ev.primary_outcome == CellOutcome.WITHHELD:
                self._shared_parent_case(resource, tester, act_op)

    def _shared_parent_case(self, resource: Resource, tester: Any, act_op: Operation) -> None:
        """The tester was refused the sub-action on the owner's fresh fixture, where it has no standing: measure it
        again on a seed of the same type that the tester already reads (``grid.shared_parent_actions``)."""
        seed = self._standing_seed(resource, tester, act_op)
        if seed is None:
            return
        s_key = ("SHARED_PARENT", act_op.key, seed.resource_id, tester.name)
        if s_key in self.tested or not self.budget.can_afford(15):
            return
        self.tested.add(s_key)
        self._append(
            self.resolver.resolve_post_action_case(
                resource=seed,
                tester_name=tester.name,
                action_op=act_op,
                spec_requires_auth=act_op.requires_auth,
                declared_channels=self.declared_channels,
                shared_parent=True,
            )
        )

    def _reference_create_cases(self, resource: Resource, plan: _MutationPlan, tester: Any) -> None:
        """The tester sends a create referencing the owner's record, after the owner's own create with it."""
        for pair_key, rel_key, create_op, name, value in self._open_reference_creates(resource, plan, tester.name):
            ctrl_key = ("REFCREATE_CONTROL_FAILED", create_op.key, resource.owner)
            if ctrl_key in self.tested:
                continue
            if not self.budget.can_afford(30):
                return
            self.tested.add(pair_key)
            ev = self.resolver.resolve_reference_create_case(
                resource=resource,
                tester_name=tester.name,
                create_op=create_op,
                field=name,
                value=value,
                spec_requires_auth=create_op.requires_auth,
                declared_channels=self.declared_channels,
            )
            if str(ev.detail or "").startswith("REFERENCE_CONTROL_"):
                self.tested.add(ctrl_key)  # the owner cannot create with its own record: no case for this owner
                continue
            self.tested.add(rel_key)
            self._append(ev)

    def _association_cases(self, resource: Resource, plan: _MutationPlan, tester: Any) -> None:
        for assoc_tpl, post_assoc, del_assoc in plan.assoc_pairs:
            tpl_parts = [p for p in assoc_tpl.strip("/").split("/") if p]
            rel_seg = tpl_parts[-2]
            ref_op = post_assoc or del_assoc
            if ref_op is None or len(ref_op.path_params) < 2:
                continue
            # The child is the route's last parameter; the parent is this resource's own concrete item path.
            p2_name = ref_op.path_params[-1]
            child_ids = resolve_assoc_child_ids(
                rel_seg,
                p2_name,
                pool=self.pool,
                identity=self.identity,
                actors=self.client.actors,
                owner=resource.owner,
                limit=2,
            )
            if not child_ids:
                continue
            concrete_paths = [
                match_trailing_slash(f"{resource.item_path.rstrip('/')}/{rel_seg}/{cid}", assoc_tpl)
                for cid in child_ids
            ]
            for a_op in (post_assoc, del_assoc):
                if a_op is None:
                    continue
                a_key = (a_op.key, resource.resource_id, tester.name)
                if a_key in self.tested:
                    continue
                if not self.budget.can_afford(12):
                    raise BudgetExhaustedError("Budget exhausted before association case")
                self.tested.add(a_key)
                a_ev = self.resolver.resolve_association_case(
                    parent_resource=resource,
                    tester_name=tester.name,
                    assoc_op=a_op,
                    assoc_path=concrete_paths[0],
                    fallback_paths=tuple(concrete_paths[1:]),
                    spec_requires_auth=a_op.requires_auth,
                    declared_channels=self.declared_channels,
                )
                self._append(a_ev)

    def _lifecycle_case(self, resource: Resource, tester: Any, rnd: str | int) -> None:
        lc_key = ("LIFECYCLE", resource.operation_path, f"{resource.owner}->{tester.name}")
        if (
            rnd != "breadth"
            and self.config.grid.enable_lifecycle_revoke
            and resource.operation_path in self.lifecycle_pairs
            and lc_key not in self.tested
        ):
            if not self.budget.can_afford(10):
                raise BudgetExhaustedError("Budget exhausted before lifecycle case")
            self.tested.add(lc_key)
            lc_ev = self.resolver.resolve_lifecycle_case(
                resource=resource,
                tester_name=tester.name,
                pair=self.lifecycle_pairs[resource.operation_path],
            )
            self._append(lc_ev)

    def _bundle_open(self, resource: Resource, plan: _MutationPlan, name: str) -> bool:
        """Whether the (seed, tester) bundle still has a case to run (anonymous: the anonymous delete)."""
        if name == "anonymous":
            return (
                self.has_anon and self.config.grid.enable_write_delete and plan.del_op is not None
                and ("DELETE_ANON", resource.operation_path, "anonymous") not in self.tested
            )
        pair = f"{resource.owner}->{name}"
        keys: list[tuple[str, ...]] = [("DELETE", resource.operation_path, pair)] if plan.del_op is not None else []
        if plan.write_method and plan.write_mutations:
            keys += [("WRITE", resource.operation_path, pair, next(iter(c.keys()), f"f{i}"))
                     for i, c in enumerate(plan.write_mutations)]
        keys += [(op.key, resource.operation_path, pair) for op in plan.post_actions]
        keys += [k[0] for k in self._open_reference_creates(resource, plan, name)]
        if resource.operation_path in self.lifecycle_pairs and self.config.grid.enable_lifecycle_revoke:
            keys.append(("LIFECYCLE", resource.operation_path, pair))
        return any(k not in self.tested for k in keys)

    def _bundle_score(self, tracker: HypothesisTracker, resource: Resource, plan: _MutationPlan, name: str) -> int:
        """Alive-intent pairs the tester's update and delete of this seed would split."""
        actions: list[tuple[str, Action, bool | None]] = []
        if plan.write_method and plan.write_mutations and name != "anonymous":
            actions.append((f"{plan.write_method} {resource.operation_path}", Action.WRITE, plan.write_req_auth))
        if plan.del_op is not None:
            actions.append((f"DELETE {resource.operation_path}", Action.DELETE, plan.del_req_auth))
        return sum(
            tracker.score(operation=op, resource_id=resource.resource_id, owner=resource.owner, action=act,
                          actor_name=name, spec_requires_auth=auth)
            for op, act, auth in actions
        )

    def _run_bundle(self, resource: Resource, plan: _MutationPlan, name: str) -> None:
        if name == "anonymous":
            self.anonymous_delete(resource, plan)
            # A skipped (unaffordable) anonymous delete is not offered again.
            self.tested.add(("DELETE_ANON", resource.operation_path, "anonymous"))
            return
        tester = self.client.actors[name]
        self.tester_cases(resource, plan, tester, 0)
        # Whatever stayed open (an update field dropped on the way) is not offered again.
        pair = f"{resource.owner}->{name}"
        self.tested.add(("DELETE", resource.operation_path, pair))
        for i, c in enumerate(plan.write_mutations):
            self.tested.add(("WRITE", resource.operation_path, pair, next(iter(c.keys()), f"f{i}")))
        for op in plan.post_actions:
            self.tested.add((op.key, resource.operation_path, pair))
        self.tested.update(("REFCREATE", op.key, pair) for op, _n, _v in plan.ref_creates)
        self.tested.add(("LIFECYCLE", resource.operation_path, pair))

    def directed(self, balanced_resources: list[Resource]) -> None:
        """Depth directed by alive intents, then the bundles nothing split in the baseline order."""
        tracker = HypothesisTracker(self.client.actors)
        tracker.observe(self.cases)
        seeds = [r for r in balanced_resources if r.collection_path]
        plans: dict[int, _MutationPlan] = {}
        while True:
            progressed = False
            for idx, resource in enumerate(seeds):
                if self.cap_reached():
                    return
                plan = plans.setdefault(idx, self.plan(resource))
                names = (["anonymous"] if self.has_anon else []) + [t.name for t in plan.first + plan.rest]
                scored = [
                    (n, self._bundle_score(tracker, resource, plan, n))
                    for n in names
                    if self._bundle_open(resource, plan, n)
                ]
                pick = pick_directed(scored)
                if pick is None:
                    continue
                self.deadline.check()
                start = len(self.cases)
                self._run_bundle(resource, plan, pick)
                tracker.observe(self.cases[start:])
                progressed = True
            if not progressed:
                break
        for in_first in (True, False):
            for idx, resource in enumerate(seeds):
                plan = plans.setdefault(idx, self.plan(resource))
                names = ((["anonymous"] if self.has_anon else []) + [t.name for t in plan.first]) if in_first else [
                    t.name for t in plan.rest
                ]
                for n in names:
                    self.deadline.check()
                    if self.cap_reached():
                        return
                    if self._bundle_open(resource, plan, n):
                        self._run_bundle(resource, plan, n)


def seed_private_owner_filter_fixtures(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    pool: SeedPool,
    fixtures: FixtureManager,
    priors: NamePriors,
    executor: CellExecutor,
) -> list[ProvisionedFixture]:
    """Create 1 disposable restricted seed on OWNER_FILTER collections whose current seeds are all public."""
    created: list[ProvisionedFixture] = []
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    if len(auth_actors) < 2:
        return created

    for col_op in openapi.operations_by_method("GET"):
        if col_op.path_params or not any(priors.is_owner_query_param(str(qp.get("name", ""))) for qp in col_op.query_params):
            continue
        item_op = find_item_operation(openapi, col_op.path)
        if item_op is None or openapi.get("POST", col_op.path) is None:
            continue
        existing = pool.for_operation(item_op.path)
        if not existing:
            continue
        plan = executor._find_access_field_plan(existing[0])
        if plan is None:
            # Also inspect POST request schema for an access-control enum/boolean field.
            post_op = openapi.get("POST", col_op.path)
            if post_op and isinstance(post_op.request_schema, dict):
                props = post_op.request_schema.get("properties")
                if isinstance(props, dict):
                    for fname, fschema in props.items():
                        if not isinstance(fschema, dict) or fschema.get("readOnly"):
                            continue
                        ev = fschema.get("enum")
                        if isinstance(ev, list) and len(ev) >= 2:
                            opens = [v for v in ev if isinstance(v, str) and priors.classify_access_enum_value(v) == "OPEN"]
                            rests = [v for v in ev if isinstance(v, str) and priors.classify_access_enum_value(v) == "RESTRICTED"]
                            if len(opens) == 1 and len(rests) == 1:
                                plan = (fname, opens[0], rests[0])
                                break
        if plan is None:
            continue
        fname, _open_val, restricted_val = plan
        has_restricted = any(
            isinstance(r.body, dict) and str((unwrap_object(r.body) or {}).get(fname, "")).upper() == str(restricted_val).upper()
            for r in existing
        )
        if has_restricted or not client.budget.can_afford(4):
            continue
        owner_name = existing[0].owner
        fx = fixtures.create_fixture(
            owner=owner_name,
            collection_path=col_op.path,
            overrides={fname: restricted_val},
        )
        if fx is not None:
            created.append(fx)
            pool.add(fx.resource)
    return created
