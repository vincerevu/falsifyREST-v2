"""False-positive guards for data shared by design (``GridConfig.fp_*``, M1-M6). Each flag is off by default and, off,
leaves the scan as it was; on, it changes only its own rule. The setups are synthetic and name no real application."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from falsifyrest import pipeline
from falsifyrest.config import GridConfig, load_config
from falsifyrest.engine.observer import EffectObserver
from falsifyrest.engine.queries import QueryCarrier
from falsifyrest.global_oracles.object_exposure import analyze_object_exposure, marks_public
from falsifyrest.grounding.identity import IdentityBinder
from falsifyrest.grounding.seed_pool import SeedPool
from falsifyrest.priors.naming import NamePriors
from falsifyrest.stages import global_oracles as global_oracles_stage
from falsifyrest.stages.zero_param import (
    comparable_read_keys,
    observed_anonymous_refusal,
    probe_zero_param_functions,
    readjudicate_noauth,
)
from falsifyrest.substrate.models import (
    Actor,
    Anchor,
    CaseResult,
    Observation,
    Probe,
    ScopeEvidenceSource,
    Verdict,
)
from falsifyrest.substrate.openapi import OpenAPISpec
from falsifyrest.verdict.adjudicator import (
    StageProbeEvidence,
    adjudicate_stage_probe,
    downgrade_cross_route_reads,
    is_cross_route_read,
)
from tests.fixtures.bola_lab import BolaLab
from tests.test_casegen import _OK, _client
from tests.test_neutrality_bola import _BASE_GRID, FLAGS_ON, _config
from tests.test_object_exposure import ACTORS as EXPOSURE_ACTORS
from tests.test_object_exposure import BODY as EXPOSURE_BODY
from tests.test_object_exposure import TASK as EXPOSURE_TASK
from tests.test_object_exposure import _ledger as _exposure_ledger

FP_FLAGS = (
    "fp_ids_by_collection",
    "fp_noauth_same_query",
    "fp_noauth_observed_refusal",
    "fp_default_security_prior",
    "fp_skip_public_objects",
    "fp_cross_route_reads_suspected",
)
SEC = [{"tokenAuth": []}]


def _spec(paths: dict[str, Any]) -> OpenAPISpec:
    return OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": paths})


def _get(security: list[dict[str, Any]] | None = SEC) -> dict[str, Any]:
    op: dict[str, Any] = {"responses": _OK}
    if security is not None:
        op["security"] = security
    return {"get": op}


def _json(body: Any, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=body)


def _probe(spec: OpenAPISpec, handler: Any, *, pool: SeedPool | None = None, queries: QueryCarrier | None = None,
           **flags: Any) -> tuple[dict[str, CaseResult], Any]:
    client, _ = _client(spec, handler, ("alice", "bob", "anonymous"))
    priors = NamePriors(enabled=True)
    cases = probe_zero_param_functions(
        client=client, openapi=spec, identity=IdentityBinder(client=client, openapi=spec, priors=priors),
        observer=EffectObserver(), priors=priors, queries=queries, seed_pool=pool, **flags,
    )
    return {c.operation: c for c in cases}, client


def _noauth_ev(**kw: Any) -> StageProbeEvidence:
    base: dict[str, Any] = dict(kind="NOAUTH", case_id="noauth:GET /things:anonymous", operation="GET /things",
                                tester="anonymous", reproduced=True, spec_requires_auth=True, statuses=(200, 200))
    return StageProbeEvidence(**{**base, **kw})


def _anon_obs(path: str, status: int, op: str, actor: str = "anonymous") -> Observation:
    return Observation(probe=Probe(f"{actor}:{path}", actor, "GET", path), status_code=status,
                       body_text="{}", body_json={}, content_type="application/json", operation_key=op)


# --- where the flags live -------------------------------------------------------------------------------------------

def test_fp_flags_are_off_in_code_and_the_chosen_set_is_on_in_load_config(tmp_path: Path) -> None:
    assert all(getattr(GridConfig(), f) is False for f in FP_FLAGS)
    (tmp_path / "openapi.json").write_text("{}", encoding="utf-8")
    (tmp_path / "run.yaml").write_text(
        "target:\n  base_url: http://lab\n  openapi: openapi.json\nactors:\n  - name: alice\n  - name: bob\n",
        encoding="utf-8",
    )
    cfg = load_config(tmp_path / "run.yaml")
    # Quality round: load_config turns on the chosen set M1, M2, M3, M5; M4 and M6 stay off.
    on = {"fp_ids_by_collection", "fp_noauth_same_query", "fp_noauth_observed_refusal", "fp_skip_public_objects"}
    assert {f: cfg.effective_settings()["grid"][f] for f in FP_FLAGS} == {f: f in on for f in FP_FLAGS}


@pytest.mark.parametrize("on", [False, True], ids=["off", "on"])
def test_run_scan_hands_each_fp_flag_to_its_mechanism(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on: bool) -> None:
    seen: dict[str, Any] = {"readjudicated": 0, "downgraded": 0}
    real_zero, real_re = pipeline.probe_zero_param_functions, pipeline.readjudicate_noauth
    real_obj, real_down = global_oracles_stage.analyze_object_exposure, pipeline.downgrade_cross_route_reads

    def zero(**kw: Any) -> Any:
        seen["zero"] = {k: kw[k] for k in ("ids_by_collection", "same_query", "default_security_prior")}
        seen["sink"] = kw["noauth_evidence"] is not None
        return real_zero(**kw)

    def again(*a: Any, **kw: Any) -> None:
        seen["readjudicated"] += 1
        real_re(*a, **kw)

    def objects(**kw: Any) -> Any:
        seen["skip_public"] = kw.get("skip_public", False)
        return real_obj(**kw)

    def down(cases: list[CaseResult]) -> list[CaseResult]:
        seen["downgraded"] += 1
        return real_down(cases)

    monkeypatch.setattr(pipeline, "probe_zero_param_functions", zero)
    monkeypatch.setattr(pipeline, "readjudicate_noauth", again)
    monkeypatch.setattr(global_oracles_stage, "analyze_object_exposure", objects)
    monkeypatch.setattr(pipeline, "downgrade_cross_route_reads", down)
    out = tmp_path / "scan"
    out.mkdir()
    grid = GridConfig(**_BASE_GRID, **FLAGS_ON, **{f: on for f in FP_FLAGS})
    summary = pipeline.run_scan(_config(out, 600, grid), transport=httpx.MockTransport(BolaLab().handler))
    assert seen["zero"] == {"ids_by_collection": on, "same_query": on, "default_security_prior": on}
    assert seen["sink"] is on
    assert seen["readjudicated"] == int(on)
    assert seen["skip_public"] is on
    assert seen["downgraded"] == int(on)
    manifest = json.loads(summary.output_paths["manifest"].read_text(encoding="utf-8"))
    assert {f: manifest["effective_settings"]["grid"][f] for f in FP_FLAGS} == {f: on for f in FP_FLAGS}


# --- M1: ids keyed by collection ------------------------------------------------------------------------------------

def _catalogue_pool() -> SeedPool:
    pool = SeedPool()
    for actor in ("alice", "bob"):
        for rid in ("1", "2"):
            pool.record_container_id("/catalogue/", actor, rid)
    pool.record_container_id("/diary", "alice", "1")  # per-user records whose small ids recur in the catalogue
    pool.record_container_id("/diary", "bob", "2")
    return pool


def test_shared_ids_in_reads_one_collection_only() -> None:
    pool = _catalogue_pool()
    assert pool.shared_ids() == set()  # the flat sets: "1" and "2" are restricted in /diary
    assert pool.shared_ids_in("/catalogue") == {"1", "2"}
    assert pool.shared_ids_in("/diary/") == set()  # nobody else sees either diary entry
    pool.record_container_id("/solo", "alice", "7")
    assert pool.shared_ids_in("/solo") == set()  # one actor listing proves nothing shared
    assert pool.shared_ids_in("/unknown") == set()


def _catalogue_handler(request: httpx.Request) -> httpx.Response:
    actor = request.headers["x-actor"]
    if request.url.path == "/catalogue/":
        return _json([{"id": 1, "name": "barbell"}, {"id": 2, "name": "plate"}])
    if request.url.path == "/diary":
        return _json({"detail": "denied"}, 403) if actor == "anonymous" else _json([{"id": 1 if actor == "alice" else 2}])
    return _json({}, 404)


def test_m1_catalogue_served_to_everyone_is_suspected_only_with_ids_by_collection() -> None:
    spec = _spec({"/catalogue/": _get(), "/diary": _get()})
    off, _ = _probe(spec, _catalogue_handler, pool=_catalogue_pool())
    assert off["GET /catalogue/"].verdict == Verdict.VIOLATED
    on, _ = _probe(spec, _catalogue_handler, pool=_catalogue_pool(), ids_by_collection=True)
    assert on["GET /catalogue/"].verdict == Verdict.SUSPECTED
    assert on["GET /catalogue/"].reason == "ANONYMOUS_UNIFORM_NON_SUBJECT_CONTENT"
    assert "GET /diary" not in on  # anonymous was refused: no NOAUTH case either way


def test_m1_record_not_shared_in_its_own_collection_stays_violated() -> None:
    pool = SeedPool()
    pool.record_container_id("/catalogue/", "alice", "1")
    pool.record_container_id("/catalogue/", "bob", "1")
    pool.record_container_id("/other", "alice", "2")  # "2" is shared elsewhere, never listed here by two actors
    pool.record_container_id("/other", "bob", "2")
    spec = _spec({"/catalogue/": _get()})
    on, _ = _probe(spec, _catalogue_handler, pool=pool, ids_by_collection=True)
    assert on["GET /catalogue/"].verdict == Verdict.VIOLATED


# --- M2: one query for anonymous and authenticated callers ----------------------------------------------------------

def _search_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/search":
        body: dict[str, Any] = {"engine": "search-v1"}
        if "term" in request.url.params:
            body["suggestions"] = []
        return _json(body)
    return _json({}, 404)


def _search_queries() -> QueryCarrier:
    queries = QueryCarrier()
    queries.record("GET /search", "alice", {"lang": "en"})
    queries.record("GET /search", "bob", {"lang": "en"})
    queries.record("GET /search", "anonymous", {"lang": "en", "term": "someone-elses-record"})
    return queries


def test_m2_anonymous_is_sent_the_authenticated_query_and_compared_like_with_like() -> None:
    spec = _spec({"/search": _get()})
    off, client_off = _probe(spec, _search_handler, queries=_search_queries())
    assert off["GET /search"].verdict == Verdict.VIOLATED  # different queries, different bodies
    anon_off = [o for o in client_off.ledger if o.probe.actor == "anonymous"]
    assert all(o.probe.query == {"lang": "en", "term": "someone-elses-record"} for o in anon_off)
    on, client_on = _probe(spec, _search_handler, queries=_search_queries(), same_query=True)
    anon_on = [o for o in client_on.ledger if o.probe.actor == "anonymous"]
    assert anon_on and all(o.probe.query == {"lang": "en"} for o in anon_on)
    assert on["GET /search"].verdict == Verdict.SUSPECTED
    assert on["GET /search"].reason == "ANONYMOUS_UNIFORM_NON_SUBJECT_CONTENT"


def test_m2_only_content_obtained_with_the_same_query_is_compared() -> None:
    queries = QueryCarrier()
    queries.record("GET /search", "alice", {"lang": "en"})
    queries.record("GET /search", "bob", {"lang": "en", "term": "x"})  # bob's content differs; not compared
    spec = _spec({"/search": _get()})
    on, _ = _probe(spec, _search_handler, queries=queries, same_query=True)
    assert on["GET /search"].verdict == Verdict.SUSPECTED
    off, _ = _probe(spec, _search_handler, queries=queries)
    assert off["GET /search"].verdict == Verdict.VIOLATED


# --- M3: declared security is a prior; VIOLATED needs an observed anonymous refusal -------------------------------

def test_m3_noauth_needs_an_observed_anonymous_refusal() -> None:
    assert adjudicate_stage_probe(_noauth_ev()).verdict == Verdict.VIOLATED  # flag off: unchanged
    prior = adjudicate_stage_probe(_noauth_ev(require_observed_refusal=True))
    assert prior is not None and prior.verdict == Verdict.SUSPECTED
    assert prior.reason == "SPEC_AUTHENTICATION_NOT_OBSERVED"
    refusal = Anchor(kind="SERVER_REFUSAL", source=ScopeEvidenceSource.SERVER_REFUSAL, operation="GET /things/{id}",
                     actor="anonymous", statuses=(401,))
    seen = adjudicate_stage_probe(_noauth_ev(require_observed_refusal=True, anonymous_refusal=refusal))
    assert seen is not None and seen.verdict == Verdict.VIOLATED
    assert [a.kind for a in seen.anchors] == ["SPEC_AUTHENTICATION", "SERVER_REFUSAL"]
    uniform = adjudicate_stage_probe(_noauth_ev(require_observed_refusal=True, anonymous_refusal=refusal,
                                                uniform_non_subject=True))
    assert uniform is not None and uniform.reason == "ANONYMOUS_UNIFORM_NON_SUBJECT_CONTENT"


def test_m3_comparable_reads_are_the_collection_and_its_item_route() -> None:
    spec = _spec({"/things/": _get(), "/things/{id}/": _get(), "/things/{id}/parts": _get(), "/other": _get()})
    assert comparable_read_keys(spec, "GET /things/") == {"GET /things/", "GET /things/{id}/"}
    actors = {"anonymous": Actor("anonymous", anonymous=True), "alice": Actor("alice")}
    item = [_anon_obs("/things/4/", 401, "GET /things/{id}/")]
    anchor = observed_anonymous_refusal(spec, "GET /things/", item, actors)
    assert anchor is not None and anchor.operation == "GET /things/{id}/" and anchor.statuses == (401,)
    for ledger in (
        [_anon_obs("/things/4/parts", 403, "GET /things/{id}/parts")],  # a sub-resource is not comparable
        [_anon_obs("/other", 403, "GET /other")],
        [_anon_obs("/things/4/", 403, "GET /things/{id}/", actor="alice")],  # an authenticated refusal
        [_anon_obs("/things/4/", 404, "GET /things/{id}/")],  # not a refusal of authentication
    ):
        assert observed_anonymous_refusal(spec, "GET /things/", ledger, actors) is None


def test_m3_readjudicate_noauth_replaces_cases_in_place() -> None:
    spec = _spec({"/things": _get(), "/things/{id}": _get(), "/notes": _get()})
    actors = {"anonymous": Actor("anonymous", anonymous=True)}
    evs = {f"noauth:GET /{p}:anonymous": _noauth_ev(case_id=f"noauth:GET /{p}:anonymous", operation=f"GET /{p}")
           for p in ("things", "notes")}
    other = CaseResult(case_id="grid:x", operation="GET /x", tester="bob", verdict=Verdict.VIOLATED, reason="R")
    cases = [adjudicate_stage_probe(ev) for ev in evs.values()]
    cases = [c for c in cases if c is not None] + [other]
    readjudicate_noauth(cases, evs, openapi=spec, observations=[_anon_obs("/things/3", 403, "GET /things/{id}")],
                        actors=actors)
    verdicts = {c.operation: (c.verdict, c.reason) for c in cases}
    assert verdicts["GET /things"] == (Verdict.VIOLATED, "SPEC_AUTHENTICATION_VIOLATION")
    assert verdicts["GET /notes"] == (Verdict.SUSPECTED, "SPEC_AUTHENTICATION_NOT_OBSERVED")
    assert cases[-1] is other


# --- M4: generator-default security is a prior -----------------------------------------------------------------------

def _default_spec(n: int = 10, *, public: int = 1) -> OpenAPISpec:
    paths = {f"/r{i}": _get(SEC) for i in range(n)}
    paths.update({f"/p{i}": _get([{"tokenAuth": []}, {}]) for i in range(public)})
    return _spec(paths)


def test_m4_default_security_keys() -> None:
    assert _default_spec().default_security_keys() == frozenset(f"GET /r{i}" for i in range(10))
    assert _default_spec(public=3).default_security_keys() == frozenset()  # 10/13 below the share
    split = _spec({**{f"/a{i}": _get(SEC) for i in range(5)}, **{f"/b{i}": _get([{"cookie": []}]) for i in range(5)}})
    assert split.default_security_keys() == frozenset()
    anon_default = _spec({f"/r{i}": _get([{"tokenAuth": []}, {}]) for i in range(10)})
    assert anon_default.default_security_keys() == frozenset()  # the dominant list admits anonymous
    root = OpenAPISpec({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "security": SEC,
                        "paths": {f"/r{i}": _get(None) for i in range(10)}})
    assert len(root.default_security_keys()) == 10  # inherited from the root counts alike
    untrusted = OpenAPISpec(_default_spec().raw, trust_security=False)
    assert untrusted.default_security_keys() == frozenset()


def test_m4_noauth_on_default_security_is_suspected() -> None:
    assert adjudicate_stage_probe(_noauth_ev(spec_security_default=True)).reason == "SPEC_AUTHENTICATION_DEFAULT_PRIOR"
    spec = _default_spec()

    def handler(request: httpx.Request) -> httpx.Response:  # per-caller content: the uniform guard does not fire
        return _json({"caller": request.headers["x-actor"]})

    off, _ = _probe(spec, handler)
    on, _ = _probe(spec, handler, default_security_prior=True)
    assert off["GET /r0"].verdict == Verdict.VIOLATED
    assert on["GET /r0"].verdict == Verdict.SUSPECTED
    assert on["GET /r0"].reason == "SPEC_AUTHENTICATION_DEFAULT_PRIOR"


# --- M5: objects the server marks public ----------------------------------------------------------------------------

def test_marks_public_flags() -> None:
    assert marks_public({"id": 1, "is_public": True})
    assert marks_public({"id": 1, "isPublic": "true"})
    assert marks_public({"id": 1, "visibility": "Public"})
    assert marks_public({"id": 1, "metadata": {"public": "true"}})
    assert not marks_public({"id": 1, "is_public": False})
    assert not marks_public({"id": 1, "visibility": "private"})
    assert not marks_public({"id": 1, "public_key": "abc"})
    assert not marks_public({"id": 1, "nested": {"deeper": {"public": True}}})
    assert not marks_public([{"public": True}])


def test_m5_public_object_is_no_exposure_target() -> None:
    public = {**EXPOSURE_BODY, "is_public": True}
    ledger = _exposure_ledger(public)
    ledger[0] = dataclasses.replace(ledger[0], body_json=public, body_text=json.dumps(public))
    kw = dict(observations=ledger, actors=EXPOSURE_ACTORS, seeds=[EXPOSURE_TASK])
    assert len(analyze_object_exposure(**kw)) == 1  # flag off: unchanged
    assert analyze_object_exposure(**kw, skip_public=True) == []
    private = {**EXPOSURE_BODY, "is_public": False}
    ledger_p = _exposure_ledger(private)
    ledger_p[0] = dataclasses.replace(ledger_p[0], body_json=private, body_text=json.dumps(private))
    assert len(analyze_object_exposure(observations=ledger_p, actors=EXPOSURE_ACTORS, seeds=[EXPOSURE_TASK],
                                       skip_public=True)) == 1


# --- M6 (reference only): cross-route reads -------------------------------------------------------------------------

def _case(operation: str, *anchors: tuple[str, ScopeEvidenceSource | None]) -> CaseResult:
    return CaseResult(case_id=f"c:{operation}", operation=operation, tester="bob", verdict=Verdict.VIOLATED,
                      reason="R", anchors=[Anchor(kind="K", source=s, operation=o, actor="bob") for o, s in anchors])


def test_m6_cross_route_reads_are_downgraded() -> None:
    refusal = ScopeEvidenceSource.SERVER_REFUSAL
    listing = _case("GET /projects", ("GET /projects/{id}", refusal))
    same = _case("GET /projects/{id}", ("GET /projects/{id}", refusal))
    excl = _case("GET /projects", ("GET /projects/{id}", refusal), ("GET /projects", ScopeEvidenceSource.LISTING_EXCLUSION))
    write = _case("PUT /projects/{id}/meta", ("GET /projects/{id}", refusal))
    spec = _case("GET /projects", ("GET /projects", None))
    assert [is_cross_route_read(c) for c in (listing, same, excl, write, spec)] == [True, False, False, False, False]
    out = downgrade_cross_route_reads([listing, same])
    assert (out[0].verdict, out[0].reason) == (Verdict.SUSPECTED, "CROSS_ROUTE_REFUSAL_ONLY")
    assert out[1] is same
