"""State-complete synthesis: for each owner, one more object of a type in each reachable non-default state.

A transition comes from the spec (see ``ownership_plans.discover_state_transitions``): a status field set to one
of its enum values, or a ``POST`` item sub-action. The object is created as its owner under the same parent as the
owner's default object, moved into the state as the owner, read back, and only then added to the seed pool with a
``state`` tag. A transition the server refuses removes the object again. Disposable targets only; the caller's
budget cap applies.
"""
from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any

from falsifyrest.grounding.routes import fill_path
from falsifyrest.stages.ownership_plans import StateTransition
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, Resource, is_soft_error_obs, unwrap_object

if TYPE_CHECKING:
    from falsifyrest.engine.fixture_payloads import ProvisionedFixture
    from falsifyrest.stages.ownership import _Synthesizer


def _field_value(res: Resource, name: str) -> Any:
    body = unwrap_object(res.body) if isinstance(res.body, dict) else None
    return body.get(name) if body else None


def _apply(synth: _Synthesizer, actor: str, fx: ProvisionedFixture, tr: StateTransition, n: int) -> Observation | None:
    if tr.kind == "field":
        return synth.fixtures.mutate_fixture(fx, actor=actor, changes={tr.field: tr.value}, method=tr.method,
                                             tag="ownership_state")
    params = synth.openapi.extract_path_params(tr.template, fx.resource.item_path)
    path = fill_path(tr.path, params)
    op = synth.openapi.match_path("POST", path)
    queries = synth.fixtures.queries
    query = queries.queries_for(op.key, actor) if queries is not None and op is not None else {}
    try:
        return synth.client.send(Probe(f"ownstate_{n}", actor, "POST", path, query=query, body=tr.body,
                                       tag="ownership_state"))
    except ProtectedOperationError:
        return None


def _read_back(synth: _Synthesizer, actor: str, res: Resource, n: int) -> dict[str, Any] | None:
    if not synth.client.budget.can_afford(1):
        return None
    op = synth.openapi.get("GET", res.operation_path)
    queries = synth.fixtures.queries
    query = queries.queries_for(op.key, actor) if queries is not None and op is not None else {}
    obs = synth.client.send(Probe(f"ownstate_rb_{n}", actor, "GET", res.item_path, query=query, tag="ownership_state"))
    if obs.is_2xx and not is_soft_error_obs(obs) and isinstance(obs.body_json, dict):
        return obs.body_json
    return None


def _fill_cell(synth: _Synthesizer, actor: str, default: Resource, tr: StateTransition, n: int) -> dict[str, Any]:
    cell: dict[str, Any] = {"actor": actor, "type": tr.template, "state": tr.state, "kind": tr.kind}
    if tr.kind == "field" and _field_value(default, tr.field) == tr.value:
        return {**cell, "status": "is_default_state"}
    fx = synth.fixtures.create_fixture(
        owner=actor, collection_path=default.collection_path or "", parent_id=default.parent_id,
        parent_path=default.parent_path,
    )
    if fx is None:
        return {**cell, "status": "create_failed"}
    obs = _apply(synth, actor, fx, tr, n)
    if obs is None or not obs.is_2xx or is_soft_error_obs(obs):
        synth.fixtures.cleanup(fx)
        return {**cell, "status": f"transition_failed:{obs.status_code if obs is not None else 'blocked'}"}
    after = _read_back(synth, actor, fx.resource, n)
    new_body = after if after is not None else fx.resource.body
    if tr.kind == "field":
        got = _field_value(dataclasses.replace(fx.resource, body=new_body), tr.field)
        if got is not None and got != tr.value:
            synth.fixtures.cleanup(fx)
            return {**cell, "status": "state_not_reached"}
    changed = new_body != fx.resource.body
    fx.resource = dataclasses.replace(fx.resource, body=new_body)
    synth.pool.add(fx.resource)
    synth.pool.tag(fx.resource, state=tr.state, state_kind=tr.kind)
    synth.created.append(fx)
    synth.report.created.append({"actor": actor, "type": tr.template, "path": fx.resource.item_path, "state": tr.state})
    return {**cell, "status": "filled", "body_changed": changed, "path": fx.resource.item_path}


def run_state_synthesis(
    synth: _Synthesizer, actors: list[str], plan: dict[str, list[StateTransition]], section: dict[str, Any]
) -> None:
    """Fill (actor, type, state) cells, shallow types first and every actor for one type before the next."""
    cells: list[dict[str, Any]] = section.setdefault("cells", [])
    n = 0
    for template in sorted(plan, key=lambda t: (synth.types[t].depth, t)):
        for tr in plan[template]:
            for actor in actors:
                if synth.out_of_budget():
                    section["stopped"] = "budget"
                    return
                default = synth.default_owned(actor, template)
                if default is None or not default.collection_path:
                    cells.append({"actor": actor, "type": template, "state": tr.state, "status": "no_default_object"})
                    continue
                n += 1
                cells.append(_fill_cell(synth, actor, default, tr, n))
