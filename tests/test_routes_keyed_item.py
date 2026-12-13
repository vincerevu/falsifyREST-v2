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
    assert find_item_operation(_spec("/tools", "/tools/name/{n}", "/tools/slug/{s}"), "/tools") is None


def test_capitalised_id_key_is_an_identifier() -> None:
    from falsifyrest.grounding.routes import extract_resource_id

    assert extract_resource_id({"Id": 7, "Name": "Studio Sites 01"}) == "7"
    assert extract_resource_id({"id": 3, "Id": 7}) == "3"
