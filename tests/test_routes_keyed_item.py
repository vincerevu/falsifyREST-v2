"""Item routes keyed by a word segment (``/tools/id/{id}``) pair with their collection."""
from __future__ import annotations

from falsifyrest.grounding.routes import find_item_operation
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}


def _spec(*paths: str) -> OpenAPISpec:
    return OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
                        "paths": {p: {"get": {"responses": _OK}} for p in paths}})


def test_keyed_item_route_pairs_when_no_direct_child() -> None:
    op = find_item_operation(_spec("/tools/", "/tools/id/{id}", "/tools/id/{id}/valves"), "/tools/")
    assert op is not None and op.path == "/tools/id/{id}"


def test_direct_child_wins_and_ambiguous_keys_do_not_pair() -> None:
    direct = find_item_operation(_spec("/tools", "/tools/{id}", "/tools/id/{id}"), "/tools")
    assert direct is not None and direct.path == "/tools/{id}"
    assert find_item_operation(_spec("/tools", "/tools/id/{i}", "/tools/uuid/{u}"), "/tools") is None
    assert find_item_operation(_spec("/evaluations", "/evaluations/feedback/{id}"), "/evaluations") is None


def test_word_listing_pairs_with_sibling_item_only_without_base_listing() -> None:
    from falsifyrest.grounding.routes import find_listing_alias_item_operation

    op = find_listing_alias_item_operation(_spec("/tasks/all", "/tasks/{id}"), "/tasks/all")
    assert op is not None and op.path == "/tasks/{id}"
    assert find_listing_alias_item_operation(_spec("/items", "/items/export", "/items/{id}"), "/items/export") is None


def test_capitalised_id_key_is_an_identifier() -> None:
    from falsifyrest.grounding.routes import extract_resource_id

    assert extract_resource_id({"Id": 7, "Name": "Studio Sites 01"}) == "7"
    assert extract_resource_id({"id": 3, "Id": 7}) == "3"


def test_delete_sub_action_is_an_item_action() -> None:
    from falsifyrest.grounding.routes import find_item_post_actions

    spec = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/projects/{id}": {"get": {"responses": _OK}},
        "/projects/{id}/background": {"delete": {"responses": _OK}},
        "/projects/{id}/archive": {"post": {"responses": _OK}},
    }})
    keys = sorted(op.key for op in find_item_post_actions(spec, "/projects/{id}"))
    assert keys == ["DELETE /projects/{id}/background", "POST /projects/{id}/archive"]


def test_patch_and_put_sub_actions_are_item_actions() -> None:
    from falsifyrest.grounding.routes import find_item_post_actions

    spec = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/timesheets/{id}": {"get": {"responses": _OK}, "patch": {"responses": _OK}},
        "/timesheets/{id}/restart": {"patch": {"responses": _OK}},
        "/timesheets/{id}/image": {"put": {"responses": _OK}},
    }})
    keys = sorted(op.key for op in find_item_post_actions(spec, "/timesheets/{id}"))
    assert keys == ["PATCH /timesheets/{id}/restart", "PUT /timesheets/{id}/image"]
