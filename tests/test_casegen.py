"""Test-case generation fixes (fixtures, actions, foreign keys, parents, filters), each on a synthetic spec."""
from __future__ import annotations

import json
from typing import Any

import httpx

from falsifyrest.engine.fixtures import FixtureManager
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.budget import RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}
_CREATED = {"201": {"description": "created"}}


def _spec(paths: dict[str, Any], schemas: dict[str, Any] | None = None) -> OpenAPISpec:
    raw: dict[str, Any] = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths}
    if schemas:
        raw["components"] = {"schemas": schemas}
    return OpenAPISpec(raw)


def _body(props: dict[str, Any], required: list[str] | None = None, media: str = "application/json") -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return {"content": {media: {"schema": schema}}}


class _ActorHeaderClient(HTTPClient):
    def send(self, probe: Any) -> Any:
        probe.headers["x-actor"] = probe.actor
        return super().send(probe)


def _client(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("alice", "bob"), limit: int = 400,
            tenants: dict[str, str] | None = None):
    budget = RequestBudget(limit)
    client = _ActorHeaderClient(
        base_url="http://lab",
        actors=[Actor(name=n, role="user", tenant=(tenants or {}).get(n), auth=AuthConfig(type="none"),
                      anonymous=(n == "anonymous")) for n in actors],
        budget=budget, openapi=spec, transport=httpx.MockTransport(handler),
    )
    return client, budget


def _stack(spec: OpenAPISpec, handler: Any, actors: tuple[str, ...] = ("alice", "bob"), *, deep: bool = True,
           tenants: dict[str, str] | None = None, limit: int = 600):
    from falsifyrest.engine.experiment import ExperimentRunner
    from falsifyrest.grid.primitives import CellExecutor
    from falsifyrest.grid.resolver import GridResolver
    from falsifyrest.grounding.identity import IdentityBinder

    client, budget = _client(spec, handler, actors, limit=limit, tenants=tenants)
    priors = NamePriors(enabled=True)
    pool = SeedPool()
    queries = QueryCarrier()
    observer = EffectObserver(sub_read_content=deep)
    identity = IdentityBinder(client=client, openapi=spec, priors=priors)
    identity.is_verified_pair = lambda *_a, **_k: True  # type: ignore[method-assign]
    fixtures = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=queries, deep_payloads=deep)
    runner = ExperimentRunner(client=client, identity=identity, fixtures=fixtures, observer=observer, queries=queries)
    executor = CellExecutor(client=client, openapi=spec, runner=runner, fixtures=fixtures, identity=identity,
                            priors=priors, observer=observer, disposable=True)
    resolver = GridResolver(executor=executor, actors=client.actors, max_cells_per_case=8)
    return client, budget, pool, fixtures, executor, resolver


def _obs(path: str, body: Any, actor: str = "alice", status: int = 200) -> Observation:
    return Observation(probe=Probe("p", actor, "GET", path), status_code=status, body_text=json.dumps(body),
                       body_json=body, content_type="application/json")


# --- static sub-read content is no evidence about one parent -----------------------------------------------------

def _summary_res(org: str, owner: str) -> Resource:
    return Resource(org, owner, "/orgs/{ref}/summary", f"/orgs/{org}/summary", "/orgs", parent_id=org,
                    parent_path=f"/orgs/{org}")


def test_sub_read_content_seen_under_two_parents_is_not_object_specific() -> None:
    on = EffectObserver(sub_read_content=True)
    static = {"limits": {"max": 10}, "features": ["a", "b"]}
    acme = _summary_res("acme", "alice")
    first = on.observe_read(_obs("/orgs/acme/summary", static), expected_resource=acme)
    assert first.has_effect and first.detail == "SUB_READ_CONTENT"
    # the tester's own parent shows the very same content
    on.observe_read(_obs("/orgs/globex/summary", static, "bob"), expected_resource=_summary_res("globex", "bob"))
    again = on.observe_read(_obs("/orgs/acme/summary", static, "bob"), expected_resource=acme,
                            control_fingerprint=first.fingerprint)
    assert not again.has_effect and again.detail == "SUB_READ_CONTENT_NOT_SPECIFIC"
    # per-parent content stays evidence
    on2 = EffectObserver(sub_read_content=True)
    a = on2.observe_read(_obs("/orgs/acme/summary", {"repos": 2}), expected_resource=acme)
    on2.observe_read(_obs("/orgs/globex/summary", {"repos": 5}, "bob"), expected_resource=_summary_res("globex", "bob"))
    t = on2.observe_read(_obs("/orgs/acme/summary", {"repos": 2}, "bob"), expected_resource=acme,
                         control_fingerprint=a.fingerprint)
    assert t.has_effect and t.detail == "SUB_READ_CONTENT"


def test_sub_read_case_reads_a_reference_parent_and_drops_static_content() -> None:
    from falsifyrest.grid.axes import Action, CellOutcome

    spec = _spec({
        "/orgs": {"get": {"responses": _OK}},
        "/orgs/{ref}": {"get": {"responses": _OK}},
        "/orgs/{ref}/summary": {"get": {"responses": _OK}},
    })

    def handler_for(static: bool):
        def handler(req: httpx.Request) -> httpx.Response:
            org = req.url.path.split("/")[2]
            if static:
                return httpx.Response(200, json={"limits": {"max": 10}, "features": ["a", "b"]})
            return httpx.Response(200, json={"repos": len(org)})
        return handler

    outcomes = {}
    for static in (True, False):
        client, _b, pool, _f, _e, resolver = _stack(spec, handler_for(static))
        pool.add(Resource("acme", "alice", "/orgs/{ref}", "/orgs/acme", "/orgs", body={"name": "acme"}))
        pool.add(Resource("globex1", "bob", "/orgs/{ref}", "/orgs/globex1", "/orgs", body={"name": "globex1"}))
        res = _summary_res("acme", "alice")
        evs = resolver.resolve_case(resource=res, tester_name="bob", action=Action.READ)
        sent = [o.probe for o in client.ledger]
        outcomes[static] = (evs[0].primary_outcome, sent)
    static_outcome, static_sent = outcomes[True]
    # the reference read went to the tester's own parent, and the static content is not reported as shown
    assert any(p.actor == "bob" and p.path == "/orgs/globex1/summary" for p in static_sent)
    assert static_outcome != CellOutcome.SHOWN
    assert outcomes[False][0] == CellOutcome.SHOWN


# --- fixture creation: valid create bodies (deep payloads) -------------------------------------------------------

def _manager(spec: OpenAPISpec, handler: Any, *, deep: bool, actors: tuple[str, ...] = ("alice", "bob")):
    client, _budget = _client(spec, handler, actors)
    pool = SeedPool()
    fm = FixtureManager(client=client, openapi=spec, seed_pool=pool, queries=QueryCarrier(), deep_payloads=deep)
    return client, pool, fm


def _posts(client: Any, path_prefix: str) -> list[Any]:
    return [o for o in client.ledger if o.probe.method == "POST" and o.probe.path.startswith(path_prefix)]


ITEM_SPEC = _spec({
    "/places": {"get": {"responses": _OK}, "post": {"requestBody": _body({"name": {"type": "string"}}), "responses": _CREATED}},
    "/places/{id}": {"get": {"responses": _OK}},
    "/labels": {"get": {"responses": _OK}},
    "/items": {"get": {"responses": _OK}, "post": {"requestBody": _body({
        "name": {"type": "string"}, "placeId": {"type": "string"},
        "labelIds": {"type": "array", "items": {"type": "string"}},
    }, ["name"]), "responses": _CREATED}},
    "/items/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
})


def test_create_adds_the_owners_own_optional_parent_when_the_bare_body_crashes() -> None:
    seen: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content or b"{}")
        seen.append(body)
        if body.get("placeId") not in ("p-alice",) or body.get("labelIds", ["l-alice"]) != ["l-alice"]:
            return httpx.Response(500, json={"error": "Unknown Error"})  # a missing parent or a made-up label
        return httpx.Response(201, json={"id": "it-1", **body})

    results = {}
    for deep in (False, True):
        seen.clear()
        client, pool, fm = _manager(ITEM_SPEC, handler, deep=deep)
        pool.record_container_id("/places", "bob", "p-bob")
        pool.record_container_id("/places", "alice", "p-alice")
        pool.record_container_id("/labels", "alice", "l-alice")
        fx = fm.create_fixture(owner="alice", collection_path="/items")
        results[deep] = (fx, [dict(b) for b in seen])
    assert results[False][0] is None
    fx, bodies = results[True]
    assert fx is not None and fx.resource.owner == "alice"
    ok = bodies[-1]
    assert ok["placeId"] == "p-alice" and ok["labelIds"] == ["l-alice"]
    # never another actor's record
    assert all(b.get("placeId") != "p-bob" for b in bodies)


SLUG_SPEC = _spec({
    "/projects": {"get": {"responses": _OK}},
    "/projects/{name}": {"get": {"responses": _OK}},
    "/projects/{name}/hooks": {"get": {"responses": _OK}, "post": {"requestBody": _body({
        "title": {"type": "string"}, "project_id": {"type": "integer"},
    }, ["title"]), "responses": _CREATED}},
    "/projects/{name}/hooks/{hid}": {"get": {"responses": _OK}},
    "/labels": {"get": {"responses": _OK}, "post": {"requestBody": _body({
        "title": {"type": "string"}, "project_id": {"type": "integer"},
    }, ["title", "project_id"]), "responses": _CREATED}},
    "/labels/{id}": {"get": {"responses": _OK}},
})


def test_integer_reference_never_carries_a_slug_and_follows_the_parent_in_the_path() -> None:
    sent: list[tuple[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content or b"{}")
        sent.append((req.url.path, body))
        if not isinstance(body.get("project_id"), int):
            return httpx.Response(422, json={"message": "cannot unmarshal string into project_id of type int64"})
        return httpx.Response(201, json={"id": 50 + len(sent), **body})

    client, pool, fm = _manager(SLUG_SPEC, handler, deep=True)
    for slug, pid in (("alpha-proj", 7), ("beta-proj", 8)):
        pool.add(Resource(slug, "alice", "/projects/{name}", f"/projects/{slug}", "/projects",
                          body={"id": pid, "name": slug}))
    fm.register_seed_template("/labels", {"title": "x", "project_id": "alpha-proj"})
    hook = fm.create_fixture(owner="alice", collection_path="/projects/beta-proj/hooks",
                             parent_id="beta-proj", parent_path="/projects/beta-proj")
    label = fm.create_fixture(owner="alice", collection_path="/labels")
    assert hook is not None and label is not None
    slugs = {"alpha-proj", "beta-proj"}
    assert all(str(b.get("project_id")) not in slugs for _p, b in sent)
    hook_body = next(b for p, b in sent if p.startswith("/projects/beta-proj/hooks"))
    assert hook_body.get("project_id", 8) == 8  # the parent the path names, by its id


UNIQUE_SPEC = _spec({
    "/teams": {"get": {"responses": _OK}, "post": {"requestBody": _body({
        "team_name": {"type": "string", "example": "demo-team"}, "public": {"type": "boolean"},
    }, ["team_name"]), "responses": _CREATED}},
    "/teams/{id}": {"get": {"responses": _OK}},
})


def test_duplicate_value_is_varied_and_the_next_create_starts_varied() -> None:
    names: set[str] = {"demo-team"}
    posts: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content or b"{}")
        posts.append(body)
        name = body.get("team_name")
        if not name:
            return httpx.Response(400, json={"errors": [{"message": "Team name is illegal in length"}]})
        if name in names:
            return httpx.Response(409, json={"errors": [{"code": "CONFLICT",
                                                         "message": f"The team named {name} already exists"}]})
        names.add(name)
        return httpx.Response(201, json={"id": len(names), "team_name": name})

    client, _pool, fm = _manager(UNIQUE_SPEC, handler, deep=True)
    first = fm.create_fixture(owner="alice", collection_path="/teams")
    n_first = len(posts)
    second = fm.create_fixture(owner="alice", collection_path="/teams")
    assert first is not None and second is not None
    assert all("team_name" in b for b in posts)  # the name is varied, never dropped
    assert len(posts) - n_first == 1  # the learned duplicate field is varied on the first body


def test_error_repair_meets_bounds_unique_sets_and_password_rules_without_envelope_keys() -> None:
    from falsifyrest.engine.fixture_payloads import deep_error_repair

    schema = {"type": "object", "properties": {"weight": {"type": "string"}, "date": {"type": "string"},
                                               "category": {"type": "integer"}, "password": {"type": "string"}}}
    fixed = deep_error_repair({"weight": "1"}, {"weight": ["Ensure this value is greater than or equal to 30."]},
                              "", status=400, schema=schema, seed="fx_a_12")
    assert fixed == {"weight": "30"}
    body = {"category": 4, "date": "2026-11-28", "value": 2}
    err = {"non_field_errors": ["The fields date, category must make a unique set."]}
    fixed = deep_error_repair(body, err, json.dumps(err), status=400, schema=schema, seed="fx_a_12",
                              pick_reference=lambda name, exclude: 3 if name == "category" else None)
    assert fixed is not None and "non_field_errors" not in fixed
    assert fixed["category"] == 3 and fixed["date"] != "2026-11-28"
    pw_err = {"errors": [{"message": "the password must be longer than 8 chars with at least 1 uppercase letter"}]}
    fixed = deep_error_repair({"username": "u1", "password": "pw-val"}, pw_err, json.dumps(pw_err), status=400,
                              schema=schema, seed="fx_a_12")
    assert fixed is not None and len(fixed["password"]) >= 12 and any(c.isupper() for c in fixed["password"])


UPLOAD_SPEC = _spec({
    "/files": {"get": {"responses": _OK}, "post": {"requestBody": _body({"fileName": {"type": "string"}}),
                                                   "responses": _CREATED}},
    "/files/{id}": {"get": {"responses": _OK}},
})


def test_unsupported_media_type_is_resent_as_multipart() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if not req.headers.get("content-type", "").startswith("multipart/form-data"):
            return httpx.Response(415, json={"message": "Expected CONTENT-TYPE to be 'multipart/form-data'"})
        return httpx.Response(201, json={"id": 3, "fileName": "x"})

    for deep, expect in ((False, False), (True, True)):
        client, _pool, fm = _manager(UPLOAD_SPEC, handler, deep=deep)
        fx = fm.create_fixture(owner="alice", collection_path="/files")
        assert (fx is not None) is expect


def test_create_path_takes_the_create_routes_trailing_slash() -> None:
    spec = _spec({
        "/api/notes/": {"get": {"responses": _OK}, "post": {"requestBody": _body({"title": {"type": "string"}}),
                                                            "responses": _CREATED}},
        "/api/notes/{id}/": {"get": {"responses": _OK}},
    })

    def handler(req: httpx.Request) -> httpx.Response:
        if not req.url.path.endswith("/"):
            return httpx.Response(403, text="<html>CSRF</html>", headers={"content-type": "text/html"})
        return httpx.Response(201, json={"id": 4, "title": "t"})

    for deep, expect in ((False, False), (True, True)):
        client, _pool, fm = _manager(spec, handler, deep=deep)
        assert (fm.create_fixture(owner="alice", collection_path="/api/notes") is not None) is expect


# --- owner control of item sub-actions -----------------------------------------------------------------------------

ACTION_SPEC = _spec({
    "/folders": {"get": {"responses": _OK}},
    "/notes": {"get": {"responses": _OK}, "post": {"requestBody": _body({"title": {"type": "string"}}, ["title"]),
                                                   "responses": _CREATED}},
    "/notes/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/notes/{id}/move": {"post": {"requestBody": _body({"folderId": {"type": "string"}}, ["folderId"]),
                                  "responses": _OK}},
    "/notes/{id}/cover": {"post": {"requestBody": _body({"image": {"type": "string", "format": "binary"}},
                                                        media="multipart/form-data"), "responses": _OK}},
})


def _note_server(folders: dict[str, set[str]]):
    notes: dict[str, dict[str, Any]] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        actor = req.headers.get("x-actor", "")
        parts = [p for p in req.url.path.split("/") if p]
        if req.method == "POST" and parts == ["notes"]:
            nid = f"n{len(notes) + 1}"
            notes[nid] = {"id": nid, "title": json.loads(req.content)["title"], "owner": actor, "folderId": None,
                          "cover": None}
            return httpx.Response(201, json=notes[nid])
        note = notes.get(parts[1]) if len(parts) > 1 and parts[0] == "notes" else None
        if note is None:
            return httpx.Response(404, json={"detail": "not found"})
        if req.method == "GET":
            return httpx.Response(200, json=note)
        if req.method == "DELETE":
            notes.pop(note["id"])
            return httpx.Response(204)
        if parts[-1] == "move":
            folder = json.loads(req.content or b"{}").get("folderId")
            if folder not in folders.get(actor, set()):
                return httpx.Response(500, json={"error": "Internal Server Error"})  # an unknown folder crashes
            note["folderId"] = folder
            return httpx.Response(200, json=note)
        if parts[-1] == "cover":
            if not req.headers.get("content-type", "").startswith("multipart/form-data"):
                return httpx.Response(415, json={"detail": "Unsupported media type"})
            note["cover"] = f"cover-{len(req.content)}"
            return httpx.Response(200, json=note)
        return httpx.Response(405)
    return handler


def test_sub_action_owner_control_uses_the_owners_records_and_the_declared_upload() -> None:
    folders = {"alice": {"f-alice"}, "bob": {"f-bob", "f-alice"}}
    controls: dict[tuple[bool, str], list[Any]] = {}
    testers: dict[tuple[bool, str], list[Any]] = {}
    for deep in (False, True):
        for suffix in ("move", "cover"):
            client, _b, pool, _f, executor, _r = _stack(ACTION_SPEC, _note_server(folders), deep=deep)
            pool.record_container_id("/folders", "bob", "f-bob")
            pool.record_container_id("/folders", "alice", "f-alice")
            res = Resource("n0", "alice", "/notes/{id}", "/notes/n0", "/notes", body={"title": "seed"})
            executor.execute_post_action(resource=res, actor_name="bob",
                                         action_op=ACTION_SPEC.get("POST", f"/notes/{{id}}/{suffix}"))
            acts = [o for o in client.ledger if o.probe.method == "POST" and o.probe.path.endswith(f"/{suffix}")]
            controls[(deep, suffix)] = [o for o in acts if o.probe.actor == "alice"]
            testers[(deep, suffix)] = [o for o in acts if o.probe.actor == "bob"]
    for suffix in ("move", "cover"):
        # without deep payloads the owner's own action fails: a made-up folder, a JSON body for an upload
        assert controls[(False, suffix)] and all(o.status_code >= 400 for o in controls[(False, suffix)])
        assert not testers[(False, suffix)]
        assert any(o.status_code == 200 for o in controls[(True, suffix)])
        assert testers[(True, suffix)]
    moved = [o.probe.body for o in controls[(True, "move")] + testers[(True, "move")]]
    assert all(b == {"folderId": "f-alice"} for b in moved)  # the owner's folder, never the tester's
    assert all(o.probe.files for o in testers[(True, "cover")])


# --- authenticated testers on creates that reference the owner's record ---------------------------------------------

REF_SPEC = _spec({
    "/folders": {"get": {"responses": _OK}},
    "/folders/{id}": {"get": {"responses": _OK}},
    "/notes": {"get": {"responses": _OK}, "post": {"requestBody": _body({
        "title": {"type": "string"}, "folderId": {"type": "string"},
    }, ["title", "folderId"]), "responses": _CREATED}},
    "/notes/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
})


def _folder_server(tenants: dict[str, str]):
    folders = {"f1": "alice", "f3": "bob"}
    notes: dict[str, dict[str, Any]] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        actor = req.headers.get("x-actor", "")
        parts = [p for p in req.url.path.split("/") if p]
        visible = [f for f, o in folders.items() if tenants.get(o) == tenants.get(actor)]
        if parts == ["folders"]:
            return httpx.Response(200, json=[{"id": f} for f in visible])
        if parts[0] == "folders":
            return httpx.Response(200, json={"id": parts[1]}) if parts[1] in visible else httpx.Response(404)
        if req.method == "POST" and parts == ["notes"]:
            body = json.loads(req.content or b"{}")
            if body.get("folderId") not in folders:
                return httpx.Response(400, json={"folderId": ["Invalid pk - object does not exist."]})
            if body["folderId"] not in visible:
                return httpx.Response(403, json={"detail": "You do not have permission to perform this action."})
            nid = f"n{len(notes) + 1}"
            notes[nid] = {"id": nid, "title": body.get("title"), "folderId": body["folderId"]}
            return httpx.Response(201, json=notes[nid])
        if parts[0] == "notes" and len(parts) == 2 and parts[1] in notes:
            if req.method == "DELETE":
                notes.pop(parts[1])
                return httpx.Response(204)
            return httpx.Response(200, json=notes[parts[1]])
        return httpx.Response(404)
    return handler


def test_create_referencing_the_owners_record_is_sent_by_a_peer_and_by_another_tenant() -> None:
    from types import SimpleNamespace

    from falsifyrest.stages.mutation_grid import stage_mutation_grid
    from falsifyrest.substrate.budget import Deadline

    tenants = {"alice": "t1", "carol": "t1", "bob": "t2"}
    found: dict[bool, list[Any]] = {}
    sent: dict[bool, list[Any]] = {}
    for deep in (False, True):
        client, budget, pool, _f, executor, resolver = _stack(
            REF_SPEC, _folder_server(tenants), ("alice", "carol", "bob"), deep=deep, tenants=tenants, limit=2000
        )
        folder = Resource("f1", "alice", "/folders/{id}", "/folders/f1", "/folders", body={"id": "f1"}, tenant="t1")
        pool.add(folder)
        pool.add(Resource("f3", "bob", "/folders/{id}", "/folders/f3", "/folders", body={"id": "f3"}, tenant="t2"))
        cfg = SimpleNamespace(
            grid=SimpleNamespace(enable_write_delete=True, enable_lifecycle_revoke=False, max_write_fields=1,
                                 coverage_first=True, hypothesis_scheduling=False, deep_grounding=deep),
            safety=SimpleNamespace(protected_operations=()),
        )
        cases: list[Any] = []
        stage_mutation_grid(
            config=cfg, balanced_resources=[folder], client=client, openapi=REF_SPEC, budget=budget,  # type: ignore[arg-type]
            deadline=Deadline(timeout_seconds=60.0), pool=pool, identity=executor.identity, priors=executor.priors,
            executor=executor, resolver=resolver, declared_channels=[], lifecycle_pairs={}, cases=cases,
        )
        found[deep] = [c for c in cases if c.operation == "POST /notes"]
        sent[deep] = [o.probe for o in client.ledger if o.probe.method == "POST"]
    assert not found[False] and not sent[False]
    by_tester = {c.tester: c for c in found[True]}
    assert set(by_tester) == {"carol", "bob"}  # one peer of the owner's tenant, one actor of another
    assert all(c.owner == "alice" and c.resource_id == "f1" for c in found[True])
    assert by_tester["bob"].measurements["primary_outcome"] == "WITHHELD"
    assert by_tester["carol"].measurements["primary_outcome"] == "SHOWN"
    posts = sent[True]
    assert posts[0].actor == "alice" and posts[0].body["folderId"] == "f1"  # the owner's own create is the control
    assert all(p.body.get("folderId") == "f1" for p in posts)


# --- query filters name a slug-addressed parent by its id ---------------------------------------------------------

QUERY_SPEC = _spec({
    "/projects": {"get": {"responses": _OK}},
    "/projects/{name}": {"get": {"responses": _OK}},
    "/tasks": {"get": {"parameters": [{"name": "project_id", "in": "query", "schema": {"type": "integer"}}],
                       "responses": _OK}},
    "/tasks/{id}": {"get": {"responses": _OK}},
})


def _task_server(seen: list[Any]):
    def handler(req: httpx.Request) -> httpx.Response:
        actor = req.headers.get("x-actor", "")
        if req.url.path.startswith("/projects/"):
            return httpx.Response(200, json={"id": 7, "name": "alpha"}) if actor == "alice" else httpx.Response(404)
        if req.url.path == "/tasks":
            pid = req.url.params.get("project_id")
            seen.append((actor, pid))
            if pid is not None and not pid.isdigit():
                return httpx.Response(400, json={"project_id": ["A valid integer is required."]})
            return httpx.Response(200, json=[{"id": 1, "project_id": 7, "title": "alice task"}])
        return httpx.Response(404)
    return handler


def test_query_filters_send_the_parents_id_never_its_slug() -> None:
    from falsifyrest.grounding.harvest_query import harvest_query_scoped_collections
    from falsifyrest.stages.cross_parent import stage_cross_parent_and_fk_read
    from falsifyrest.substrate.budget import Deadline

    sent: dict[bool, list[Any]] = {}
    for deep in (False, True):
        seen: list[Any] = []
        client, budget, pool, _f, executor, _r = _stack(QUERY_SPEC, _task_server(seen), deep=deep)
        pool.add(Resource("alpha", "alice", "/projects/{name}", "/projects/alpha", "/projects",
                          body={"id": 7, "name": "alpha"}))
        harvest_query_scoped_collections(client=client, openapi=QUERY_SPEC, seed_pool=pool, queries=QueryCarrier(),
                                         target_ops=[QUERY_SPEC.get("GET", "/tasks")], reference_ids=deep)
        stage_cross_parent_and_fk_read(client=client, openapi=QUERY_SPEC, budget=budget,
                                       deadline=Deadline(timeout_seconds=60.0), pool=pool, executor=executor,
                                       priors=executor.priors, cases=[], reference_ids=deep)
        sent[deep] = list(seen)
    assert ("alice", "alpha") in sent[False]  # the baseline sends the slug
    assert sent[True] and all(pid == "7" for _a, pid in sent[True])
    assert any(a == "bob" for a, _p in sent[True])  # the filter case itself still runs


# --- foreign-key injection: the same-tenant peer, nested references, file paths ----------------------------------

FK_SPEC = _spec({
    "/boards/{id}": {"get": {"responses": _OK}},
    "/files/{id}": {"get": {"responses": _OK}},
    "/cards": {"post": {"requestBody": _body({
        "title": {"type": "string"},
        "members": {"type": "array", "items": {"type": "object", "properties": {
            "board_id": {"type": "integer"}, "role": {"type": "string"}}, "required": ["board_id"]}},
    }, ["title"]), "responses": _CREATED}},
    "/cards/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/notes": {"post": {"requestBody": _body({
        "title": {"type": "string"}, "attachment_path": {"type": "string"},
    }, ["title"]), "responses": _CREATED}},
    "/notes/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
})


def _fk_server():
    store: dict[str, dict[str, Any]] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        actor = req.headers.get("x-actor", "")
        parts = [p for p in req.url.path.split("/") if p]
        if parts[0] in ("boards", "files"):  # private records: only the owner reads them
            return httpx.Response(200, json={"id": int(parts[1])}) if actor == "alice" else httpx.Response(403)
        if req.method == "POST":
            rid = f"{parts[0]}-{len(store) + 1}"
            store[rid] = {"id": rid, **json.loads(req.content or b"{}")}  # stores any reference it is given
            return httpx.Response(201, json=store[rid])
        if parts[1] not in store:
            return httpx.Response(404)
        if req.method == "DELETE":
            store.pop(parts[1])
            return httpx.Response(204)
        return httpx.Response(200, json=store[parts[1]])
    return handler


def test_fk_injection_adds_the_same_tenant_peer_nested_references_and_file_paths() -> None:
    from falsifyrest.stages.fk_injection import stage_fk_injection
    from falsifyrest.substrate.budget import Deadline

    tenants = {"alice": "t1", "carol": "t1"}
    found: dict[bool, list[Any]] = {}
    for deep in (False, True):
        client, budget, pool, fixtures, executor, _r = _stack(
            FK_SPEC, _fk_server(), ("alice", "carol"), deep=deep, tenants=tenants, limit=1500
        )
        pool.add(Resource("11", "alice", "/boards/{id}", "/boards/11", "/boards", body={"id": 11}, tenant="t1"))
        pool.add(Resource("5", "alice", "/files/{id}", "/files/5", "/files",
                          body={"id": 5, "attachment_path": "uploads/alice/report.pdf"}, tenant="t1"))
        cases: list[Any] = []
        stage_fk_injection(
            client=client, openapi=FK_SPEC, budget=budget, deadline=Deadline(timeout_seconds=60.0), pool=pool,
            fixtures=fixtures, runner=executor.runner, executor=executor, priors=executor.priors,
            verified_identities={}, cases=cases, deep=deep,
        )
        found[deep] = cases
    assert not found[False]
    by_op = {c.operation: c for c in found[True]}
    assert set(by_op) == {"POST /cards", "POST /notes"}
    assert all(c.tester == "carol" and c.owner == "alice" for c in found[True])  # a peer of the owner's tenant
    assert by_op["POST /cards"].measurements["fk_field"] == "members[].board_id"
    assert by_op["POST /cards"].resource_id == "11"
    assert by_op["POST /notes"].measurements["fk_field"] == "attachment_path"
    assert by_op["POST /notes"].resource_id == "5"


# --- cross-parent swap at every level, with a parent-scoped admin ------------------------------------------------

SWAP_SPEC = _spec({
    "/orgs/{org}": {"get": {"responses": _OK}},
    "/orgs/{org}/teams/{team}": {"get": {"responses": _OK}},
    "/orgs/{org}/teams/{team}/docs/{doc}": {"get": {"responses": _OK}},
})


def _org_server():
    members = {"alice": {"o1"}, "bob": {"o2"}, "padm": {"o2"}}
    teams = {"t1x": "o1", "t2x": "o2"}
    docs = {"d1": {"id": "d1", "title": "alice quarterly plan"}}

    def handler(req: httpx.Request) -> httpx.Response:
        actor = req.headers.get("x-actor", "")
        parts = [p for p in req.url.path.split("/") if p]
        if parts[1] not in members.get(actor, set()):
            return httpx.Response(403, json={"detail": "not a member"})
        if len(parts) == 2:
            return httpx.Response(200, json={"id": parts[1]})
        if teams.get(parts[3]) != parts[1]:
            return httpx.Response(404, json={"detail": "no such team"})
        if len(parts) == 4:
            return httpx.Response(200, json={"id": parts[3]})
        doc = docs.get(parts[5])  # fetched by id alone: the team is not checked
        return httpx.Response(200, json=doc) if doc else httpx.Response(404)
    return handler


def test_swap_reaches_every_parent_level_and_a_parent_scoped_admin() -> None:
    from falsifyrest.stages.cross_parent import stage_cross_parent_and_fk_read
    from falsifyrest.substrate.budget import Deadline

    tenants = {"alice": "t1", "bob": "t2", "padm": "t2"}
    found: dict[bool, list[Any]] = {}
    for deep in (False, True):
        client, budget, pool, _f, executor, _r = _stack(SWAP_SPEC, _org_server(), ("alice", "bob", "padm"),
                                                        deep=deep, tenants=tenants)
        client.actors["padm"] = Actor(name="padm", role="PROJECTADMIN", tenant="t2", auth=AuthConfig(type="none"))
        for rid, owner, org in (("o1", "alice", "o1"), ("o2", "bob", "o2")):
            pool.add(Resource(rid, owner, "/orgs/{org}", f"/orgs/{org}", "/orgs", body={"id": rid}))
        for rid, owner, org in (("t1x", "alice", "o1"), ("t2x", "bob", "o2")):
            pool.add(Resource(rid, owner, "/orgs/{org}/teams/{team}", f"/orgs/{org}/teams/{rid}", f"/orgs/{org}/teams",
                              body={"id": rid}, parent_id=org, parent_path=f"/orgs/{org}"))
        pool.add(Resource("d1", "alice", "/orgs/{org}/teams/{team}/docs/{doc}", "/orgs/o1/teams/t1x/docs/d1",
                          "/orgs/o1/teams/t1x/docs", body={"id": "d1"}, parent_id="t1x",
                          parent_path="/orgs/o1/teams/t1x"))
        cases: list[Any] = []
        stage_cross_parent_and_fk_read(client=client, openapi=SWAP_SPEC, budget=budget,
                                       deadline=Deadline(timeout_seconds=60.0), pool=pool, executor=executor,
                                       priors=executor.priors, cases=cases, reference_ids=deep, multi_level=deep)
        found[deep] = cases
    assert not found[False]  # the 2-level pass alone: the team is checked against its org, nothing shown
    ids = {c.case_id for c in found[True]}
    assert ids == {f"swap:GET /orgs/{{org}}/teams/{{team}}/docs/{{doc}}:d1:{t}:L1" for t in ("bob", "padm")}
    assert all(c.owner == "alice" and c.resource_id == "d1" for c in found[True])


# --- the owner's non-public objects first ---------------------------------------------------------------------------

def test_seed_selection_prefers_objects_private_by_a_nested_flag_or_an_empty_share_list() -> None:
    from falsifyrest.stages.selection import select_balanced_resources

    pool = SeedPool()
    for rid, body in (("p-open", {"metadata": {"public": "true"}}), ("p-closed", {"metadata": {"public": "false"}})):
        pool.add(Resource(rid, "alice", "/projects/{id}", f"/projects/{rid}", "/projects", body={"id": rid, **body}))
    for rid, shared in (("r-shared", ["bob"]), ("r-private", [])):
        pool.add(Resource(rid, "alice", "/recipes/{id}", f"/recipes/{rid}", "/recipes",
                          body={"id": rid, "shared": shared}))
    priors = NamePriors(enabled=True)
    off = {r.resource_id for r in select_balanced_resources(pool, max_per_operation=1, priors=priors)}
    on = {r.resource_id for r in select_balanced_resources(pool, max_per_operation=1, priors=priors, deep=True)}
    assert off == {"p-open", "r-shared"}  # neither flag is read without deep grounding: insertion order
    assert on == {"p-closed", "r-private"}


# --- user filters on listings pointing at another owner ---------------------------------------------------------

FILTER_SPEC = _spec({
    "/docs": {"get": {"parameters": [{"name": "owner_id", "in": "query", "schema": {"type": "integer"}}],
                      "responses": _OK}},
    "/docs/{id}": {"get": {"responses": _OK}},
})


def _doc_server():
    uid = {"alice": "7", "bob": "8"}
    docs = [{"id": "d1", "owner_id": 7, "title": "alice private"}, {"id": "d2", "owner_id": 8, "title": "bob private"}]

    def handler(req: httpx.Request) -> httpx.Response:
        actor = req.headers.get("x-actor", "")
        parts = [p for p in req.url.path.split("/") if p]
        if len(parts) == 2:
            doc = next((d for d in docs if d["id"] == parts[1] and str(d["owner_id"]) == uid.get(actor)), None)
            return httpx.Response(200, json=doc) if doc else httpx.Response(404)
        wanted = req.url.params.get("owner_id") or uid.get(actor)  # the filter is trusted as given
        return httpx.Response(200, json=[d for d in docs if str(d["owner_id"]) == wanted])
    return handler


def test_owner_filter_on_a_listing_points_at_another_owner() -> None:
    from types import SimpleNamespace

    from falsifyrest.stages.cross_parent import stage_cross_parent_and_fk_read
    from falsifyrest.substrate.budget import Deadline

    found: dict[bool, list[Any]] = {}
    for deep in (False, True):
        client, budget, pool, _f, executor, _r = _stack(FILTER_SPEC, _doc_server(), deep=deep)
        executor.identity.verify = lambda name: SimpleNamespace(  # type: ignore[method-assign]
            principal={"alice": "7", "bob": "8"}[name], unique_values=())
        pool.add(Resource("d1", "alice", "/docs/{id}", "/docs/d1", "/docs", body={"id": "d1", "owner_id": 7}))
        pool.add(Resource("d2", "bob", "/docs/{id}", "/docs/d2", "/docs", body={"id": "d2", "owner_id": 8}))
        cases: list[Any] = []
        stage_cross_parent_and_fk_read(client=client, openapi=FILTER_SPEC, budget=budget,
                                       deadline=Deadline(timeout_seconds=60.0), pool=pool, executor=executor,
                                       priors=executor.priors, cases=cases, reference_ids=deep, multi_level=deep)
        found[deep] = cases
    assert not found[False]
    assert {c.case_id for c in found[True]} == {"qfk:GET /docs:owner_id:d1:bob", "qfk:GET /docs:owner_id:d2:alice"}


def test_blank_attribute_named_by_a_hal_error_is_filled_for_an_action_without_a_body_schema() -> None:
    from falsifyrest.engine.fixture_payloads import hal_fill_missing

    err = {"_type": "Error", "errorIdentifier": "urn:x:PropertyConstraintViolation", "message": "Name can't be blank.",
           "_embedded": {"details": {"attribute": "name"}}}
    filled = hal_fill_missing({}, err, None, "act_3")
    assert filled is not None and isinstance(filled["name"], str) and filled["name"]
    declared = hal_fill_missing({}, err, {"type": "object", "properties": {"name": {"type": "string"}}}, "s")
    assert declared is not None and "name" in declared
    # an attribute the declared schema does not have is not invented; a present one is not overwritten
    assert hal_fill_missing({}, err, {"type": "object", "properties": {"title": {"type": "string"}}}, "s") is None
    assert hal_fill_missing({"name": "x"}, err, None, "s") is None


HAL_ACTION_SPEC = _spec({
    "/boards": {"get": {"responses": _OK}, "post": {"requestBody": _body({"title": {"type": "string"}}, ["title"]),
                                                    "responses": _CREATED}},
    "/boards/{id}": {"get": {"responses": _OK}, "delete": {"responses": _OK}},
    "/boards/{id}/rename": {"post": {"responses": _OK}},
})


def _hal_board_server():
    boards: dict[str, dict[str, Any]] = {}
    blank = {"_type": "Error", "errorIdentifier": "urn:x:PropertyConstraintViolation",
             "message": "Name can't be blank.", "_embedded": {"details": {"attribute": "name"}}}

    def handler(req: httpx.Request) -> httpx.Response:
        parts = [p for p in req.url.path.split("/") if p]
        if req.method == "POST" and parts == ["boards"]:
            bid = f"b{len(boards) + 1}"
            boards[bid] = {"id": bid, "title": json.loads(req.content)["title"], "name": None}
            return httpx.Response(201, json=boards[bid])
        board = boards.get(parts[1]) if len(parts) > 1 else None
        if board is None:
            return httpx.Response(404)
        if req.method == "GET":
            return httpx.Response(200, json=board)
        if req.method == "DELETE":
            boards.pop(board["id"])
            return httpx.Response(204)
        name = json.loads(req.content or b"{}").get("name")
        if not name:
            return httpx.Response(422, json=blank)
        board["name"] = name
        return httpx.Response(200, json=board)
    return handler


def test_action_without_a_body_schema_gets_the_attribute_its_hal_error_names() -> None:
    ok: dict[bool, bool] = {}
    for deep in (False, True):
        client, _b, _p, _f, executor, _r = _stack(HAL_ACTION_SPEC, _hal_board_server(), deep=deep)
        res = Resource("b0", "alice", "/boards/{id}", "/boards/b0", "/boards", body={"title": "seed"})
        executor.execute_post_action(resource=res, actor_name="bob",
                                     action_op=HAL_ACTION_SPEC.get("POST", "/boards/{id}/rename"))
        ctrl = [o for o in client.ledger if o.probe.actor == "alice" and o.probe.path.endswith("/rename")]
        ok[deep] = any(o.status_code == 200 for o in ctrl)
    assert ok == {False: False, True: True}
