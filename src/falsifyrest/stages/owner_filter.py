"""Owner/user filters on listing reads pointing at another owner (deep grounding).

``GET /things?owner=<alice's id>`` read by a tester the server refuses alice's thing to: the owner's filtered listing
must list the record (control), and the tester's filtered listing listing that same record twice is the leak. Only
the refused record's own id in the tester's listing counts, never shared text, so public records listed for everyone
are no evidence.
"""
from __future__ import annotations

from typing import Any

from falsifyrest.engine.fixture_payloads import id_shaped
from falsifyrest.grounding.harvest_query import query_param_schema
from falsifyrest.grounding.routes import extract_resource_id
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.vocabulary import USER_FILTER_PARAM_MARKERS
from falsifyrest.stages.cross_parent_levels import scoped_admin_outside
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    CaseResult,
    Probe,
    Resource,
    extract_collection_list,
    is_soft_error_obs,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import StageProbeEvidence, adjudicate_stage_probe


def lists_record(obs: Any, rid: str) -> bool:
    """``obs`` is a clean 2xx listing with an item whose own id is ``rid``."""
    if obs is None or not obs.is_2xx or obs.is_html or is_soft_error_obs(obs):
        return False
    items = obs.body_json if isinstance(obs.body_json, list) else extract_collection_list(obs.body_json)
    return any(isinstance(it, dict) and str(extract_resource_id(it) or "") == rid for it in items or ())


def owner_filter_value(ident: Any, param: str, schema: dict[str, Any] | None) -> str | None:
    """The owner's value for a user filter: its email for an email filter, a name for a name filter, else its id."""
    low = param.lower()
    values = sorted(getattr(ident, "unique_values", ()) or ())
    if "email" in low:
        return next((v for v in values if "@" in v), None)
    if "name" in low:
        return next((v for v in values if "@" not in v and not v.isdigit()), None)
    principal = str(getattr(ident, "principal", "") or "")
    return principal if principal and id_shaped(principal, schema) else None


def stage_owner_filter_reads(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    budget: RequestBudget,
    deadline: Deadline,
    seeds: list[Resource],
    identity: Any,
    priors: NamePriors,
    refusal_anchor_for: Any,
    is_admin: Any,
    cases: list[CaseResult],
) -> None:
    """QUERY_FK_READ cases for user filters on 0-parameter listings, filtered to another owner."""
    actors = [a for a in client.actors.values() if not a.anonymous]
    for op in openapi.operations_by_method("GET"):
        deadline.check()
        if op.path_params or priors.is_self_identity_path(op.path):
            continue
        params = [str(p.get("name", "")) for p in op.query_params if isinstance(p, dict) and p.get("name")]
        params = [p for p in params if any(m in p.lower() for m in USER_FILTER_PARAM_MARKERS)]
        col = op.path.rstrip("/") or "/"
        records = [r for r in seeds if (r.collection_path or "").rstrip("/") == col]
        owners_seen: set[str] = set()
        for record in records:
            if record.owner in owners_seen or len(owners_seen) >= 3:
                continue
            owners_seen.add(record.owner)
            ident = identity.verify(record.owner) if identity is not None else None
            for param in params[:2]:
                value = owner_filter_value(ident, param, query_param_schema(op, param)) if ident else None
                if value is not None and _filter_cases(client, budget, op, param, value, record, actors,
                                                       refusal_anchor_for, is_admin, cases):
                    break


def _filter_cases(client: HTTPClient, budget: RequestBudget, op: Any, param: str, value: str, record: Resource,
                  actors: list[Any], refusal_anchor_for: Any, is_admin: Any, cases: list[CaseResult]) -> bool:
    owner = client.actors.get(record.owner)
    tenant = record.tenant or getattr(owner, "tenant", None)
    query = {param: value}
    ctrl: Any = None
    found = False
    for tester in actors:
        if tester.name == record.owner or (is_admin(tester) and not scoped_admin_outside(tester, tenant)):
            continue
        if not budget.can_afford(7):
            return found
        anchor = refusal_anchor_for(record, tester.name)
        if anchor is None:
            continue
        if ctrl is None:
            ctrl = client.send(Probe(f"ofilt_ctrl:{record.owner}:{op.path}", record.owner, "GET", op.path,
                                     query=query, tag="control"))
        if not lists_record(ctrl, record.resource_id):
            return found
        shown = [client.send(Probe(f"ofilt_t{i}:{tester.name}:{op.path}", tester.name, "GET", op.path, query=query,
                                   tag="grid_read")) for i in (1, 2)]
        if not all(lists_record(o, record.resource_id) for o in shown):
            continue
        case = adjudicate_stage_probe(
            StageProbeEvidence(
                kind="QUERY_FK_READ",
                case_id=f"qfk:{op.key}:{param}:{record.resource_id}:{tester.name}",
                operation=op.key,
                tester=tester.name,
                reproduced=True,
                owner=record.owner,
                resource_id=record.resource_id,
                anchor=anchor,
                measurements={"action": "READ", "fk_query_param": param, "owner_filter": True,
                              "primary_statuses": [o.status_code for o in shown if o.status_code is not None]},
            )
        )
        if case is not None:
            cases.append(case)
            found = True
    return found
