"""r18 guards against false positives seen on the retired v3 labs: each is a mechanism, not an application."""
from __future__ import annotations

from pathlib import Path

from falsifyrest.config import load_config
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.global_oracles.role_lattice import is_non_record_subpath
from falsifyrest.grid.cell_read import _is_sibling_view_listing
from falsifyrest.substrate.models import Observation, Probe, Resource
from falsifyrest.substrate.openapi import OpenAPISpec

_OK = {"200": {"description": "ok"}}
_SECURED = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "security": [{"bearer": []}],
    "paths": {"/version": {"get": {"responses": _OK}}, "/open": {"get": {"security": [], "responses": _OK}}},
}


def _csv(path: str) -> Observation:
    text = "id,title\r\nabc,Post one\r\n"
    return Observation(probe=Probe("p", "editor", "GET", path), status_code=200, body_text=text, content_type="text/csv")


def _comment() -> Resource:
    return Resource(
        resource_id="c9", owner="owner", operation_path="/comments/{id}", item_path="/comments/c9",
        collection_path="/comments",
    )


def test_opaque_download_counts_only_when_the_path_names_the_record() -> None:
    observer = EffectObserver()
    export = observer.observe_read(_csv("/posts/export/"), expected_resource=_comment(), collection_mode=True)
    assert export.has_effect is False
    download = observer.observe_read(_csv("/comments/c9/download"), expected_resource=_comment())
    assert download.has_effect is True and download.detail == "OPAQUE_CONTENT"


def test_rpc_style_caller_subpaths_are_not_records() -> None:
    assert is_non_record_subpath("preferences")
    assert is_non_record_subpath("get-preferences")
    assert is_non_record_subpath("update_settings")
    assert not is_non_record_subpath("selectlist")
    assert not is_non_record_subpath("get-series")
    assert not is_non_record_subpath("preferences-export")


def test_sibling_word_listing_is_a_view_not_the_collection() -> None:
    def res(item: str, col: str) -> Resource:
        return Resource(resource_id="9", owner="a", operation_path="/x/{id}", item_path=item, collection_path=col)

    assert _is_sibling_view_listing(res("/api/Series/9", "/api/Series/series-with-annotations"))
    assert _is_sibling_view_listing(res("/api/v1/tasks/9", "/api/v1/tasks/all"))
    assert not _is_sibling_view_listing(res("/api/tasks/9", "/api/tasks"))
    assert not _is_sibling_view_listing(res("/widgets/id/9", "/widgets"))
    assert not _is_sibling_view_listing(res("/projects/3/tasks/9", "/projects/3/tasks"))


def test_untrusted_spec_security_is_unknown() -> None:
    trusted = OpenAPISpec(_SECURED)
    assert trusted.get("GET", "/version").requires_auth is True
    assert trusted.get("GET", "/open").requires_auth is False
    untrusted = OpenAPISpec(_SECURED, trust_security=False)
    assert untrusted.get("GET", "/version").requires_auth is None
    assert untrusted.get("GET", "/open").requires_auth is None


def test_spec_authoritative_config_defaults_true(tmp_path: Path) -> None:
    (tmp_path / "openapi.json").write_text("{}", encoding="utf-8")
    body = (
        "target:\n  base_url: http://127.0.0.1:1\n  openapi: ./openapi.json\n{extra}"
        "output_dir: ./out\nactors:\n  - name: alice\n"
    )
    (tmp_path / "a.yaml").write_text(body.format(extra=""), encoding="utf-8")
    assert load_config(tmp_path / "a.yaml").target.spec_authoritative is True
    (tmp_path / "b.yaml").write_text(body.format(extra="  spec_authoritative: false\n"), encoding="utf-8")
    assert load_config(tmp_path / "b.yaml").target.spec_authoritative is False


def test_reference_lists_without_ids_are_uniform_non_subject() -> None:
    from falsifyrest.stages.zero_param import uniform_non_subject

    locales = [{"fileName": "ja", "renderName": "Japanese", "hash": "88k/wc+DgFjX"}]
    assert uniform_non_subject([locales, locales], [locales], {"user_a"}) is True
    users = [{"id": 7, "name": "studio"}]
    assert uniform_non_subject([users, users], [users], set()) is False
    named = [{"fileName": "ja", "owner": "user_a"}]
    assert uniform_non_subject([named, named], [named], {"user_a"}) is False
