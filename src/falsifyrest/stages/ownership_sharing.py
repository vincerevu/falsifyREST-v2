"""Sharing-relation synthesis: objects an owner has granted to a peer (owned / shared-with-peer / foreign).

For each creatable type with a share route (``POST /things/{id}/members``, ``.../share``, ``.../invitations``,
``.../collaborators``) the owner creates a disposable object, grants a peer access (same tenant first, never a
higher role than the owner), and the object is recorded as a seed owned by the owner, visible to the peer, tagged
``relation=shared``. The grant is only recorded when the peer can read the object afterwards. At the end the grant
is revoked (when the spec has a revoke route) and the object deleted. Protected, auth-flow and principal routes
are never used; disposable targets only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from falsifyrest.engine.fixture_payloads import ProvisionedFixture
from falsifyrest.grounding.routes import extract_resource_id, fill_path
from falsifyrest.stages.ownership_plans import ShareRoute, choose_peer
from falsifyrest.substrate.http_client import ProtectedOperationError
from falsifyrest.substrate.models import Observation, Probe, is_soft_error_obs

if TYPE_CHECKING:
    from falsifyrest.stages.ownership import _Synthesizer


@dataclass
class SharedFixture(ProvisionedFixture):
    """A synthesised object with an outstanding grant: ``revoke`` is ``(owner, method, path)`` or None."""

    revoke: tuple[str, str, str] | None = None
    peer: str = ""


def _grantee_value(ident: Any, member_field: str) -> str | None:
    if "email" in member_field.lower():
        return next((v for v in sorted(getattr(ident, "unique_values", ())) if "@" in v), None)
    return ident.principal


def _send(synth: _Synthesizer, probe: Probe) -> Observation | None:
    try:
        return synth.client.send(probe)
    except ProtectedOperationError:
        return None


def _grant_body(route: ShareRoute, grantee: str) -> dict[str, Any]:
    body = dict(route.body)
    body[route.member_field] = grantee
    if route.level_field and route.level_value is not None:
        body[route.level_field] = route.level_value
    return body


def _revoke_call(route: ShareRoute, params: dict[str, str], owner: str, grant: Observation, grantee: str) -> tuple[str, str, str] | None:
    if not route.revoke_path:
        return None
    path = fill_path(route.revoke_path, params)
    if route.revoke_by_member:
        member_id = extract_resource_id(grant.body_json) if isinstance(grant.body_json, dict) else None
        path = re.sub(r"\{[^/{}]+\}$", member_id or grantee, path)
    return (owner, route.revoke_method, path)


def _share_cell(synth: _Synthesizer, owner: str, template: str, route: ShareRoute, identity: Any, n: int) -> dict[str, Any]:
    actors = synth.client.actors
    peer = choose_peer(actors[owner], [actors[a] for a in synth.actor_names])
    cell: dict[str, Any] = {"owner": owner, "type": template, "relation": "shared"}
    if peer is None:
        return {**cell, "status": "no_eligible_peer"}
    cell["peer"] = peer.name
    default = synth.default_owned(owner, template)
    if default is None or not default.collection_path:
        return {**cell, "status": "no_default_object"}
    ident = identity.verify(peer.name) if identity is not None else None
    grantee = _grantee_value(ident, route.member_field) if ident is not None else None
    if not grantee:
        return {**cell, "status": "peer_identity_unverified"}
    fx = synth.fixtures.create_fixture(owner=owner, collection_path=default.collection_path,
                                       parent_id=default.parent_id, parent_path=default.parent_path)
    if fx is None:
        return {**cell, "status": "create_failed"}
    shared = SharedFixture(resource=fx.resource, peer=peer.name)
    params = synth.openapi.extract_path_params(template, fx.resource.item_path)
    grant = _send(synth, Probe(f"ownshare_{n}", owner, "POST", fill_path(route.grant_path, params),
                               body=_grant_body(route, grantee), tag="ownership_share"))
    if grant is None or not grant.is_2xx or is_soft_error_obs(grant):
        synth.fixtures.cleanup(fx)
        return {**cell, "status": f"grant_failed:{grant.status_code if grant is not None else 'blocked'}"}
    shared.revoke = _revoke_call(route, params, owner, grant, grantee)
    synth.created.append(shared)  # from here on the cleanup revokes and deletes it, whatever happens next
    seen = _send(synth, Probe(f"ownshare_chk_{n}", peer.name, "GET", fx.resource.item_path, tag="ownership_share"))
    if seen is None or not seen.is_2xx or is_soft_error_obs(seen):
        return {**cell, "status": "grant_not_visible_to_peer", "path": fx.resource.item_path}
    synth.pool.add(fx.resource)
    synth.pool.tag(fx.resource, relation="shared", shared_with=(peer.name,))
    if fx.resource.collection_path:
        synth.pool.record_container_id(fx.resource.collection_path, peer.name, fx.resource.resource_id)
    synth.report.created.append({"actor": owner, "type": template, "path": fx.resource.item_path, "shared_with": peer.name})
    return {**cell, "status": "filled", "revocable": shared.revoke is not None, "path": fx.resource.item_path}


def run_sharing_synthesis(
    synth: _Synthesizer, routes: dict[str, ShareRoute], identity: Any, section: dict[str, Any]
) -> None:
    """One shared object per (owner, type with a share route), shallow types first."""
    cells: list[dict[str, Any]] = section.setdefault("cells", [])
    n = 0
    for template in sorted(routes, key=lambda t: (synth.types[t].depth, t)):
        for owner in synth.actor_names:
            if synth.out_of_budget():
                section["stopped"] = "budget"
                return
            n += 1
            cells.append(_share_cell(synth, owner, template, routes[template], identity, n))


def revoke_grant(fixtures: Any, fx: ProvisionedFixture) -> bool | None:
    """Take back a grant (as its owner) before the object is deleted. None: nothing to revoke."""
    call = getattr(fx, "revoke", None)
    if call is None:
        return None
    owner, method, path = call
    if not fixtures.client.budget.can_afford(1):
        return False
    try:
        obs = fixtures.client.send(Probe("ownshare_revoke", owner, method, path, tag="ownership_share_revoke"))
    except ProtectedOperationError:
        return False
    return (obs.is_2xx and not is_soft_error_obs(obs)) or obs.is_not_found

