"""Which route creates a member of a collection, read from the spec's shape rather than from route names."""
from __future__ import annotations

from falsifyrest.grounding.routes import find_item_operation
from falsifyrest.substrate.models import Operation
from falsifyrest.substrate.openapi import OpenAPISpec, match_trailing_slash


def _is_param(segment: str) -> bool:
    return segment.startswith("{") and segment.endswith("}")


def _static_tail(op_path: str, base: str) -> str | None:
    """The one static segment of ``op_path`` right under ``base`` (``/chats/new`` -> ``new``), else None."""
    if not op_path.startswith(base + "/"):
        return None
    tail = op_path[len(base) + 1 :].strip("/")
    if not tail or "/" in tail or _is_param(tail):
        return None
    return tail


def _object_shape(schema: object) -> frozenset[str]:
    """Property names of the object a response schema describes (a nullable ``anyOf`` wrapper unwrapped)."""
    if not isinstance(schema, dict):
        return frozenset()
    for union in ("anyOf", "oneOf"):
        variants = [v for v in schema.get(union) or () if isinstance(v, dict) and v.get("type") != "null"]
        if len(variants) == 1:
            return _object_shape(variants[0])
    props = schema.get("properties")
    return frozenset(props) if isinstance(props, dict) else frozenset()


def _item_shaped_creator(openapi: OpenAPISpec, base: str, item_op: Operation) -> Operation | None:
    """``POST <base>/<word>`` taking a body and answering with the item's own object (``POST /chats/new``).

    A creator is recognised by what it returns: an object with the same properties ``GET <base>/{id}`` returns.
    Listing or search routes answer with arrays or envelopes, so they do not qualify."""
    item_shape = _object_shape(item_op.response_schema)
    if len(item_shape) < 2:
        return None
    for op in openapi.operations_by_method("POST"):
        if _static_tail(op.path.rstrip("/"), base) is None or op.request_schema is None:
            continue
        if _object_shape(op.response_schema) == item_shape:
            return op
    return None


def resolve_create_op(openapi: OpenAPISpec, collection_path: str) -> tuple[Operation, str, str] | None:
    """The operation, concrete path and item-base template that create one member of ``collection_path``.

    The item-base template is the collection template whose ``/{id}`` route reads what was created.

    Tried in order: ``POST <collection>``, a static ``POST <collection>/create``, ``PUT <collection>`` (a PUT whose
    template ends in a static segment), then a static ``POST <collection>/<word>`` that returns the item schema.
    A templated route such as ``POST <collection>/{id}`` is an update and never counts, even when the concrete path
    ``<collection>/create`` happens to match it."""
    base = collection_path.rstrip("/")
    post_op = openapi.match_path("POST", collection_path)
    if post_op is not None and not _is_param(post_op.path.rstrip("/").rsplit("/", 1)[-1]):
        return post_op, collection_path, post_op.path
    create_candidate = f"{base}/create"
    create_op = openapi.match_path("POST", create_candidate)
    if create_op is not None and create_op.path.rstrip("/").endswith("/create"):
        return create_op, match_trailing_slash(create_candidate, create_op.path), create_op.path.rstrip("/")[: -len("/create")]
    put_op = openapi.match_path("PUT", collection_path)
    if put_op is not None and not _is_param(put_op.path.rstrip("/").rsplit("/", 1)[-1]):
        return put_op, match_trailing_slash(collection_path, put_op.path), put_op.path
    item_op = find_item_operation(openapi, base)
    if item_op is None:
        return None
    # The collection's own template: as many segments of the item route as ``base`` has (``/widgets/id/{id}`` -> ``/widgets``).
    item_base = "/" + "/".join(item_op.path.strip("/").split("/")[: len(base.strip("/").split("/"))])
    creator = _item_shaped_creator(openapi, item_base, item_op)
    if creator is None:
        return None
    word = creator.path.rstrip("/").rsplit("/", 1)[-1]
    return creator, match_trailing_slash(f"{base}/{word}", creator.path), item_base


def scalar_identifier(body: object) -> str | None:
    """A create response that is the new identifier alone (``"my-item-2"`` or ``42``), as a string."""
    if isinstance(body, bool) or not isinstance(body, (str, int)):
        return None
    text = str(body).strip()
    return text if text and "/" not in text and " " not in text else None


def item_path_for(collection_path: str, item_template: str, resource_id: str) -> str:
    """The concrete item path: the collection's concrete segments, then the rest of the item template with the
    last parameter set to ``resource_id`` (``/widgets`` + ``/widgets/id/{id}`` -> ``/widgets/id/<rid>``)."""
    concrete = [s for s in collection_path.strip("/").split("/") if s]
    if concrete and concrete[-1] == "create":
        concrete = concrete[:-1]
    template = [s for s in item_template.strip("/").split("/") if s]
    aligned = len(template) > len(concrete) and all(_is_param(t) or t == c for t, c in zip(template, concrete, strict=False))
    if not aligned and sum(_is_param(t) for t in template) == 1:
        # The item lives elsewhere (``POST /bases/{b}/tables`` reads back at ``/tables/{id}``): fill its template.
        concrete, tail = [], template
    else:
        tail = template[len(concrete) :] if aligned else template[-1:]
    if tail and _is_param(tail[-1]):
        tail = [*tail[:-1], resource_id]
    path = "/" + "/".join([*concrete, *tail])
    return match_trailing_slash(path, item_template)
