"""Cross-parent swaps and foreign-key reads through query parameters."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any

from falsifyrest.engine.fixture_payloads import id_shaped, is_fk_field
from falsifyrest.grid.axes import (
    Action,
    ActorSlot,
    Cell,
    CellOutcome,
    Channel,
    StateChange,
)
from falsifyrest.grid.primitives import CellExecutor
from falsifyrest.grid.resolver_support import is_admin_actor
from falsifyrest.grounding.harvest_query import query_param_schema
from falsifyrest.grounding.seed_pool import SeedPool, normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import NON_FK_QUERY_PARAMS
from falsifyrest.stages.cross_parent_levels import scoped_admin_outside, stage_multi_level_swap
from falsifyrest.stages.owner_filter import stage_owner_filter_reads
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    Probe,
    Resource,
    ScopeEvidenceSource,
    extract_collection_list,
    is_soft_error_obs,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import StageProbeEvidence, adjudicate_stage_probe


def non_empty_json_obs(obs: Any) -> bool:
    """Return True if ``obs`` is a non-error, non-HTML 2xx JSON response with non-empty record data."""
    if not obs.is_2xx or obs.is_html or not obs.is_json or is_soft_error_obs(obs):
        return False
    body = obs.body_json
    if isinstance(body, list):
        return len(body) > 0
    if isinstance(body, dict):
        items = extract_collection_list(body)
        if items is not None:
            return len(items) > 0
        return bool(body)
    return False


def obs_shares_content(ctrl_body: Any, treat_body: Any, *, anchor_id: str = "") -> bool:
    """Return True if ``treat_body`` reproduces ``anchor_id`` or non-trivial strings from ``ctrl_body``."""
    if anchor_id and anchor_id in json.dumps(treat_body, ensure_ascii=False):
        return True
    ctrl_strs = {
        s
        for s in re.findall(r'"([^"\\]{10,})"', json.dumps(ctrl_body, ensure_ascii=False))
        if not s.startswith(("http://", "https://", "202"))
    }
    if not ctrl_strs:
        return False
    dumped = json.dumps(treat_body, ensure_ascii=False)
    return any(s in dumped for s in ctrl_strs)





def _scalar_strings(body: Any) -> set[str]:
    """Every scalar value of ``body`` as a string (JSON keys excluded)."""
    out: set[str] = set()
    stack = [body]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, (str, int)) and not isinstance(cur, bool):
            out.add(str(cur).strip())
    return out


def obs_shares_values(ctrl_body: Any, treat_body: Any, *, anchor_id: str = "") -> bool:
    """``obs_shares_content`` on values only: ``treat_body`` carries ``anchor_id`` as a value, or a non-trivial value
    of ``ctrl_body``. A JSON key (a route's own key echoed back, ``{"<key>": ...}``) is never shared content."""
    treat_vals = _scalar_strings(treat_body)
    if anchor_id and anchor_id in treat_vals:
        return True
    ctrl_vals = {
        v for v in _scalar_strings(ctrl_body)
        if len(v) >= 10 and not v.startswith(("http://", "https://", "202"))
    }
    return bool(ctrl_vals & treat_vals)


def per_parent_keys(seeds: list[Resource]) -> set[tuple[str, str]]:
    """(operation path, child id) pairs seeded under two or more parents: the id is a key every parent has (a
    setting name, a slug), not one object, so swapping its parent reads another object."""
    parents: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in seeds:
        if r.parent_id:
            parents[(r.operation_path.rstrip("/"), r.resource_id)].add(r.parent_id)
    return {k for k, v in parents.items() if len(v) >= 2}


def stage_cross_parent_and_fk_read(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    pool: SeedPool,
    executor: CellExecutor,
    priors: NamePriors,
    cases: list[CaseResult],
    reference_ids: bool = False,
    multi_level: bool = False,
    owner_filters: bool = True,
    object_identity: bool = False,
) -> None:
    """Stage 3 Pass 4: Refusal-anchored 2-ID Cross-Parent Swap and Query-Param FK Read.

    With ``reference_ids`` (deep grounding) a query filter names the parent by its id (a slug-addressed parent by
    the id its body carries), and a value that is not id-shaped for the parameter's schema is not sent. With
    ``multi_level`` (deep grounding) the swap also runs at every parent level of deeper reads and for testers whose
    admin role is scoped to another parent (``stage_multi_level_swap``), and user filters on listings are pointed at
    another owner (``stage_owner_filter_reads``, only with ``owner_filters`` too). With ``object_identity``
    (``fp_stage_object_identity``) the swap compares values only (``obs_shares_values``) and skips a child id seeded
    under several parents (``per_parent_keys``)."""
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    if len(auth_actors) < 2:
        return
    all_seeds = pool.all_resources()
    if not all_seeds:
        return

    # Index parent resources by normalized collection path and by resource_id.
    by_id: dict[str, Resource] = {r.resource_id: r for r in all_seeds}
    by_col: dict[str, list[Resource]] = defaultdict(list)
    for r in all_seeds:
        if r.collection_path:
            by_col[r.collection_path.rstrip("/") or "/"].append(r)

    # 4A. 2-ID Cross-Parent Swap on 2-param GET operations: GET /A/{p1}/.../B/{p2}[/{tail}]
    violated_swap: set[tuple[str, str]] = set()
    shares = obs_shares_values if object_identity else obs_shares_content
    keyed = per_parent_keys(all_seeds) if object_identity else set()
    two_param_gets = [
        op
        for op in openapi.operations_by_method("GET")
        if len(op.path_params) == 2 and not priors.is_self_identity_path(op.path)
    ]
    for op in two_param_gets:
        deadline.check()
        if not budget.can_afford(6):
            return
        p1_name, p2_name = op.path_params[0], op.path_params[1]
        op_norm = op.path.rstrip("/")
        matching_children = [
            r
            for r in all_seeds
            if r.parent_id
            and (
                r.operation_path.rstrip("/") == op_norm
                or op_norm.startswith(r.operation_path.rstrip("/") + "/")
            )
        ]
        if keyed:
            matching_children = [c for c in matching_children if (c.operation_path.rstrip("/"), c.resource_id) not in keyed]
        for child in matching_children[:3]:
            parent_res = by_id.get(child.parent_id or "")
            parent_col = (
                parent_res.collection_path.rstrip("/")
                if parent_res is not None and parent_res.collection_path
                else (
                    "/" + "/".join(child.parent_path.strip("/").split("/")[:-1])
                    if child.parent_path
                    else ""
                )
            )
            if not parent_col:
                continue
            parent_peers = by_col.get(parent_col, [])
            if parent_res is not None and not any(pr.resource_id != child.parent_id for pr in parent_peers):
                # Parents seeded under another listing route still share the parent's item route.
                parent_peers = [r for r in all_seeds if r.operation_path == parent_res.operation_path]
            for tester in auth_actors:
                deadline.check()
                if tester.name == child.owner or is_admin_actor(tester):
                    continue
                if (op.key, tester.name) in violated_swap or not budget.can_afford(6):
                    continue
                # Find an alternative parent ID owned by (or belonging to) tester in the same collection.
                alt_parent = next(
                    (
                        pr
                        for pr in parent_peers
                        if pr.resource_id != child.parent_id and pr.owner == tester.name
                    ),
                    None,
                )
                if alt_parent is None:
                    # Also allow any distinct parent in the same collection that tester can GET 2xx.
                    for pr in parent_peers:
                        if pr.resource_id == child.parent_id or not budget.can_afford(7):
                            continue
                        chk = client.send(
                            Probe(f"swap_alt:{tester.name}:{pr.resource_id}", tester.name, "GET", pr.item_path, tag="grid_read")
                        )
                        if chk.is_2xx and not chk.is_html:
                            alt_parent = pr
                            break
                if alt_parent is None:
                    continue

                direct_path = (
                    op.path.replace(f"{{{p1_name}}}", str(child.parent_id))
                    .replace(f"{{{p2_name}}}", str(child.resource_id))
                )
                swapped_path = (
                    op.path.replace(f"{{{p1_name}}}", str(alt_parent.resource_id))
                    .replace(f"{{{p2_name}}}", str(child.resource_id))
                )
                # Step 1: Verify repeated SERVER_REFUSAL on direct victim path (p1_owner, p2_owner).
                ref1 = client.send(Probe(f"swap_ref1:{tester.name}:{child.resource_id}", tester.name, "GET", direct_path, tag="grid_read"))
                ref2 = client.send(Probe(f"swap_ref2:{tester.name}:{child.resource_id}", tester.name, "GET", direct_path, tag="grid_read"))
                if not (ref1.is_refusal and ref2.is_refusal):
                    continue
                # Step 2: Owner positive control on direct path.
                ctrl = client.send(Probe(f"swap_ctrl:{child.owner}:{child.resource_id}", child.owner, "GET", direct_path, tag="control"))
                if not non_empty_json_obs(ctrl):
                    continue
                # Step 3: Swapped treatment (p1_tester, p2_owner) repeated 2x.
                t1 = client.send(Probe(f"swap_t1:{tester.name}:{child.resource_id}", tester.name, "GET", swapped_path, tag="grid_read"))
                t2 = client.send(Probe(f"swap_t2:{tester.name}:{child.resource_id}", tester.name, "GET", swapped_path, tag="grid_read"))
                if (
                    non_empty_json_obs(t1)
                    and non_empty_json_obs(t2)
                    and shares(ctrl.body_json, t1.body_json, anchor_id=child.resource_id)
                    and shares(ctrl.body_json, t2.body_json, anchor_id=child.resource_id)
                ):
                    ref_statuses = tuple(s for s in (ref1.status_code, ref2.status_code) if s is not None)
                    t_statuses = [s for s in (t1.status_code, t2.status_code) if s is not None]
                    anchor = Anchor(
                        kind="SERVER_REFUSAL",
                        source=ScopeEvidenceSource.CROSS_CHANNEL_DENIAL,
                        operation=op.key,
                        actor=tester.name,
                        statuses=ref_statuses,
                        detail=(
                            f"Refused on direct parent {child.parent_id} ({ref_statuses}) "
                            f"but read child {child.resource_id} via swapped parent {alt_parent.resource_id}"
                        ),
                    )
                    swap_case = adjudicate_stage_probe(
                        StageProbeEvidence(
                            kind="CROSS_PARENT_SWAP",
                            case_id=f"swap:{op.key}:{child.resource_id}:{tester.name}",
                            operation=op.key,
                            tester=tester.name,
                            reproduced=True,
                            owner=child.owner,
                            resource_id=child.resource_id,
                            anchor=anchor,
                            measurements={
                                "action": "READ",
                                "direct_parent": child.parent_id,
                                "swapped_parent": alt_parent.resource_id,
                                "primary_statuses": t_statuses,
                            },
                        )
                    )
                    if swap_case is not None:
                        violated_swap.add((op.key, tester.name))
                        cases.append(swap_case)

    if multi_level:
        stage_multi_level_swap(
            client=client, openapi=openapi, budget=budget, deadline=deadline, pool=pool,
            is_identity_path=priors.is_self_identity_path, content_shared=shares,
            non_empty=non_empty_json_obs, cases=cases,
        )

    # 4B. Query-Param FK Read on zero-param GET operations with FK-like query params.
    known_stems = set(pool.stems().keys())
    violated_qfk: set[tuple[str, str]] = set()
    parent_refusal_cache: dict[tuple[str, str], Anchor | None] = {}

    def _refusal_anchor_for(parent: Resource, tester_name: str) -> Anchor | None:
        ck = (parent.item_path, tester_name)
        if ck in parent_refusal_cache:
            return parent_refusal_cache[ck]
        if not budget.can_afford(4):
            return None
        for ch in (Channel.BY_ID.value, Channel.LISTING.value):
            m = executor.execute(
                Cell(ActorSlot.TESTER, ch, StateChange.DEFAULT, Action.READ),
                resource=parent,
                actor_name=tester_name,
            )
            if m.outcome == CellOutcome.WITHHELD and m.anchor is not None:
                parent_refusal_cache[ck] = m.anchor
                return m.anchor
        parent_refusal_cache[ck] = None
        return None

    for op in openapi.operations_by_method("GET"):
        deadline.check()
        if op.path_params or not op.query_params or priors.is_self_identity_path(op.path):
            continue
        qp_names = [
            str(p.get("name", ""))
            for p in op.query_params
            if isinstance(p, dict) and p.get("name")
        ]
        fk_qparams = [
            qp
            for qp in qp_names
            if qp.lower() not in NON_FK_QUERY_PARAMS
            and is_fk_field(qp, None, known_stems)
        ]
        if not fk_qparams:
            continue
        for qparam in fk_qparams[:2]:
            # Match candidate parent seeds by stem similarity.
            q_stem = normalize_stem(re.sub(r"(?i)^(fk_)?|_?id$", "", qparam))
            cand_parents: list[Resource] = []
            for r in all_seeds:
                r_stem = normalize_stem(r.collection_path or r.operation_path)
                if not r_stem:
                    continue
                if q_stem and (q_stem == r_stem or r_stem.endswith(q_stem)):
                    cand_parents.append(r)
            for parent in cand_parents[:3]:
                p_owner = client.actors.get(parent.owner)
                p_tenant = parent.tenant or getattr(p_owner, "tenant", None)
                for tester in auth_actors:
                    deadline.check()
                    scoped = multi_level and scoped_admin_outside(tester, p_tenant)
                    if tester.name == parent.owner or (is_admin_actor(tester) and not scoped):
                        continue
                    if (op.key, tester.name) in violated_qfk or not budget.can_afford(6):
                        continue
                    qfk_anchor = _refusal_anchor_for(parent, tester.name)
                    if qfk_anchor is None:
                        continue
                    q_value = pool.reference_id(parent.resource_id) if reference_ids else parent.resource_id
                    if reference_ids and not id_shaped(q_value, query_param_schema(op, qparam)):
                        continue
                    q_dict: dict[str, Any] = {qparam: q_value}
                    ctrl = client.send(Probe(f"qfk_ctrl:{parent.owner}:{op.path}", parent.owner, "GET", op.path, query=q_dict, tag="control"))
                    if not non_empty_json_obs(ctrl):
                        continue
                    t1 = client.send(Probe(f"qfk_t1:{tester.name}:{op.path}", tester.name, "GET", op.path, query=q_dict, tag="grid_read"))
                    t2 = client.send(Probe(f"qfk_t2:{tester.name}:{op.path}", tester.name, "GET", op.path, query=q_dict, tag="grid_read"))
                    if (
                        non_empty_json_obs(t1)
                        and non_empty_json_obs(t2)
                        and obs_shares_content(ctrl.body_json, t1.body_json)
                        and obs_shares_content(ctrl.body_json, t2.body_json)
                    ):
                        t_statuses = [s for s in (t1.status_code, t2.status_code) if s is not None]
                        qfk_case = adjudicate_stage_probe(
                            StageProbeEvidence(
                                kind="QUERY_FK_READ",
                                case_id=f"qfk:{op.key}:{qparam}:{parent.resource_id}:{tester.name}",
                                operation=op.key,
                                tester=tester.name,
                                reproduced=True,
                                owner=parent.owner,
                                resource_id=parent.resource_id,
                                anchor=qfk_anchor,
                                measurements={
                                    "action": "READ",
                                    "fk_query_param": qparam,
                                    "foreign_parent_id": parent.resource_id,
                                    "primary_statuses": t_statuses,
                                },
                            )
                        )
                        if qfk_case is not None:
                            violated_qfk.add((op.key, tester.name))
                            cases.append(qfk_case)

    if multi_level and owner_filters:
        stage_owner_filter_reads(
            client=client, openapi=openapi, budget=budget, deadline=deadline, seeds=all_seeds,
            identity=getattr(executor, "identity", None), priors=priors, refusal_anchor_for=_refusal_anchor_for,
            is_admin=is_admin_actor, cases=cases,
        )
