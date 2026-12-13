"""Foreign-key parent links for seeds whose collection has no listing route."""
from __future__ import annotations

from falsifyrest.grounding.parent_links import link_foreign_key_parents
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.substrate.models import Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}
SPEC = OpenAPISpec(
    {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "paths": {
            "/templates": {"get": {"responses": _OK}},
            "/templates/{id}": {"get": {"responses": _OK}},
            "/versions/{id}": {"get": {"responses": _OK}},
            "/projects/{id}": {"get": {"responses": _OK}},
        },
    }
)


def _template(rid: str) -> Resource:
    return Resource(rid, "alice", "/templates/{id}", f"/templates/{rid}", "/templates", body={"id": rid})


def _version(rid: str, body: dict) -> Resource:
    return Resource(rid, "alice", "/versions/{id}", f"/versions/{rid}", "/versions", body=body)


def test_child_without_listing_gets_its_single_fk_parent() -> None:
    pool = SeedPool()
    pool.add(_template("79"))
    pool.add(_template("90"))
    pool.add(_version("90", {"id": 90, "templateId": 79, "ownerId": "u1"}))
    assert link_foreign_key_parents(pool, SPEC) == 1
    linked = pool.find("90", operation_path="/versions/{id}")
    assert linked is not None
    assert (linked.parent_id, linked.parent_path) == ("79", "/templates/79")
    assert pool.find_by_item_path("/templates/79") is not None


def test_no_link_when_ambiguous_or_listed_or_owner_key() -> None:
    pool = SeedPool()
    pool.add(_template("79"))
    pool.add(Resource("7", "alice", "/projects/{id}", "/projects/7", "/projects", body={"id": "7"}))
    # Two FK parents resolve: ambiguous, no link.
    pool.add(_version("1", {"templateId": 79, "projectId": 7}))
    # Only an owner key names a seeded object: never a parent.
    pool.add(_version("2", {"userId": 79}))
    # The template has its own listing route, so it keeps no parent even with a resolvable FK.
    pool.add(Resource("80", "alice", "/templates/{id}", "/templates/80", "/templates", body={"projectId": 7}))
    assert link_foreign_key_parents(pool, SPEC) == 0


def test_nested_seed_takes_the_parent_named_in_its_path() -> None:
    from falsifyrest.grounding.parent_links import link_path_parents

    spec = OpenAPISpec(
        {
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "paths": {
                "/tasks/{id}": {"get": {"responses": _OK}},
                "/tasks/{taskID}/comments/{commentID}": {"get": {"responses": _OK}},
            },
        }
    )
    pool = SeedPool()
    pool.add(Resource("1", "bob", "/tasks/{taskID}/comments/{commentID}", "/tasks/2/comments/1", "/tasks/2/comments"))
    assert link_path_parents(pool, spec) == 1
    linked = pool.find("1", operation_path="/tasks/{taskID}/comments/{commentID}")
    assert linked is not None and (linked.parent_id, linked.parent_path) == ("2", "/tasks/2")
