"""Write-field choice and body repair are driven by the field's declared type, its value and the server's own message."""
from __future__ import annotations

from falsifyrest.engine.fixture_payloads import (
    _field_messages,
    rejected_fields,
    repair_rejected_body,
    sanitize_named_identifier,
    unique_violation_fields,
)
from falsifyrest.grid.axes import ActorSlot
from falsifyrest.grid.cell_base import _accepts_text, _is_free_text
from falsifyrest.grid.primitives_support import resolve_actor_slots
from falsifyrest.substrate.models import Actor, AuthConfig, Observation, Probe


def test_free_text_excludes_structured_values() -> None:
    assert _is_free_text("Weekly notes")
    assert _is_free_text(None)
    for value in ("2026-01-02T00:00:00Z", "12.50", "#00BCD4", "6f1c2a7e-1b2c-4d5e-8f90-a1b2c3d4e5f6",
                  "https://example.invalid/x", "someone@example.invalid", 3, True, ["a"], {"k": 1}):
        assert not _is_free_text(value), value


def test_declared_format_or_pattern_rules_out_a_text_canary() -> None:
    assert _accepts_text({"type": "string"}, "plain")
    assert not _accepts_text({"type": "string", "format": "date-time"}, None)
    assert not _accepts_text({"type": "string", "format": "uuid"}, None)
    assert not _accepts_text({"type": "string", "pattern": "^#[0-9a-f]{6}$"}, None)


def test_nested_form_errors_name_the_field() -> None:
    body = {"code": 400, "message": "Validation Failed",
            "errors": {"children": {"begin": {"errors": ["Please enter a valid date and time."]}, "end": {}}}}
    assert ("begin", "Please enter a valid date and time.") in _field_messages(body)


def test_single_string_validation_message_names_the_field() -> None:
    body = {"message": "memoryAt must be a date string", "error": "Bad Request", "statusCode": 400}
    assert rejected_fields({"memoryAt": "x", "year": 1}, body, "") == {"memoryAt"}


def test_echoed_value_identifies_the_rejected_field() -> None:
    sent = {"created": "assoc_created-val", "right": 0}
    text = '{"message":"parsing time \\"assoc_created-val\\" as \\"2006-01-02\\""}'
    assert repair_rejected_body(sent, {"message": "parsing time"}, text) == {"right": 0}


def test_duplicate_value_is_not_repaired_by_dropping() -> None:
    body = {"status": "error", "messages": {"name": ["The name has already been taken."]}}
    assert repair_rejected_body({"name": "a"}, body, "") is None


def test_unrelated_rejection_is_left_alone() -> None:
    assert repair_rejected_body({"title": "a"}, {"message": "Struct is invalid"}, "Struct is invalid") is None


def test_database_integrity_errors_name_the_duplicated_column() -> None:
    assert unique_violation_fields({}, "sqlite3.IntegrityError) UNIQUE constraint failed: users.username") == {"username"}
    assert unique_violation_fields({}, 'duplicate key value violates unique constraint "x" DETAIL: Key (slug)=(a)') == {"slug"}
    assert unique_violation_fields({}, "Duplicate entry 'a' for key 'labels.name'") == {"name"}


def test_identifier_charset_rejection_rewrites_only_the_named_field() -> None:
    msg = '{"detail": "Only alphanumeric characters and underscores are allowed in the id"}'
    out = sanitize_named_identifier({"id": "fx_1_id-val", "name": "My tool-1"}, msg)
    assert out == {"id": "fx_1_id_val", "name": "My tool-1"}
    assert sanitize_named_identifier({"id": "a-b"}, '{"detail": "Not found"}') is None


def _actor(name: str, role: str, tenant: str | None = None) -> Actor:
    return Actor(name=name, role=role, tenant=tenant, auth=AuthConfig(type="bearer", static_value=f"tok-{name}"))


def test_untenanted_deployment_binds_a_lower_role_but_no_peer() -> None:
    actors = {a.name: a for a in (_actor("boss", "admin"), _actor("ed", "editor"), _actor("op", "operator"),
                                  _actor("vi", "viewer"))}
    slots = resolve_actor_slots(owner=actors["boss"], tester=actors["ed"], actors=actors)
    assert slots[ActorSlot.LOWER_ROLE] == "vi"
    assert ActorSlot.PEER not in slots


def test_partly_tenanted_deployment_keeps_tenant_scoping() -> None:
    actors = {a.name: a for a in (_actor("boss", "admin"), _actor("ed", "editor"), _actor("vi", "viewer", "t1"))}
    slots = resolve_actor_slots(owner=actors["boss"], tester=actors["ed"], actors=actors)
    assert ActorSlot.LOWER_ROLE not in slots


def _obs(status: int, body: object = None, text: str = "", headers: dict[str, str] | None = None) -> Observation:
    return Observation(Probe("p1", "bob", "GET", "/api/items/7"), status, headers=headers or {}, body_text=text,
                       body_json=body)


def test_client_error_that_refuses_access_is_a_refusal() -> None:
    assert _obs(400, {"message": "Not found or no item.read access", "statusCode": 400}).is_refusal
    assert _obs(400, {"detail": "You do not have permission to access this resource."}).is_denied
    assert not _obs(400, {"message": ["name must be a string"]}).is_refusal
    assert not _obs(422, {"detail": [{"loc": ["body", "x"], "msg": "Field required"}]}).is_refusal


def test_redirect_elsewhere_is_a_refusal_but_slash_canonicalisation_is_not() -> None:
    assert _obs(302, headers={"Location": "https://host.invalid/login"}).is_refusal
    assert _obs(302, text='<meta http-equiv="refresh" content="0;url=\'http://h/login\'" />').is_refusal
    assert not _obs(307, headers={"location": "/api/items/7/"}).is_refusal


def test_named_fields_take_precedence_over_echoed_values() -> None:
    body = {"memoryAt": "x", "title": "some longer title"}
    err = {"message": "memoryAt must be a date string"}
    assert rejected_fields(body, err, 'memoryAt must be a date string; got "some longer title"') == {"memoryAt"}


def _redirect(probe_path: str, location: str) -> Observation:
    probe = Probe("p", "viewer", "GET", probe_path)
    return Observation(probe, 302, headers={"Location": location})


def test_redirect_to_the_same_page_under_a_base_path_is_no_refusal() -> None:
    assert not _redirect("/notes/1", "https://host.invalid/api/v1/notes/1/").is_refusal
    assert not _redirect("/notes/1", "/notes/1").is_refusal
    assert _redirect("/notes/1", "https://host.invalid/login?next=/notes/1").is_refusal
