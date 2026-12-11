"""Offline tests for benchmark provenance in manifest.json and report.md."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from falsifyrest import __version__ as PACKAGE_VERSION
from falsifyrest.substrate.models import (
    Anchor,
    CaseResult,
    EvidenceTier,
    Finding,
    ScopeEvidenceSource,
    Verdict,
    ViolationBasis,
)
from falsifyrest.substrate.sanitizer import REDACTED, Sanitizer
from falsifyrest.verdict.reporter import (
    NOT_RECORDED,
    detect_code_version,
    render_markdown_report,
    write_run_outputs,
)

SAVED_V2_MEMOS_DIR = Path(r"C:\falsifyREST-runs\baseline-v2\memos\v2-memos-g8-2571")


def test_manifest_and_report_record_openapi_hash_code_version_and_unrecorded_reset(
    tmp_path: Path,
) -> None:
    spec_path = tmp_path / "openapi.json"
    spec_bytes = json.dumps({"openapi": "3.0.3", "paths": {}}).encode("utf-8")
    spec_path.write_bytes(spec_bytes)
    expected_hash = hashlib.sha256(spec_bytes).hexdigest()

    paths = write_run_outputs(
        output_dir=tmp_path / "out",
        cases=[],
        findings=[],
        sanitizer=Sanitizer(),
        metadata={
            "target_base_url": "http://127.0.0.1:9999",
            "openapi_path": str(spec_path),
            "stopped_early": "BUDGET_EXHAUSTED",
            "seed_count": 12,
            "budget": {"limit": 100, "used": 99, "remaining": 1},
        },
    )

    manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))
    report = paths["report"].read_text(encoding="utf-8")

    # 1. OpenAPI SHA-256 recorded accurately
    assert manifest["openapi_path"] == str(spec_path)
    assert manifest["openapi_sha256"] == expected_hash
    assert f"- **OpenAPI SHA-256:** `{expected_hash}`\n" in report

    # 2. Code version recorded with package version and git commit (in this git checkout)
    code_ver = manifest["code_version"]
    assert code_ver["package"] == PACKAGE_VERSION
    assert isinstance(code_ver["git_commit"], str) and len(code_ver["git_commit"]) == 40
    assert isinstance(code_ver["git_dirty"], bool)
    assert f"- **Code version:** `{PACKAGE_VERSION}` (`{code_ver['git_commit'][:12]}`" in report

    # 3. Reset state explicitly marked NOT_RECORDED when omitted
    assert manifest["state_reset"]["status"] == NOT_RECORDED
    assert manifest["state_reset"]["recorded"] is False
    assert f"- **State reset:** `{NOT_RECORDED}`\n" in report

    # 4. Existing user report additions preserved
    assert "- **Run status:** Stopped early (`BUDGET_EXHAUSTED`)\n" in report
    assert "- **Seeds acquired:** `12`\n" in report

    # 5. Legacy artifact hashes preserved
    assert set(manifest["artifacts"]) == {"findings.json", "results.json", "report.md"}


def test_provenance_handles_missing_openapi_and_explicit_reset_and_unavailable_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fail_git(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise OSError("git not installed")

    monkeypatch.setattr(subprocess, "run", _fail_git)

    code_ver = detect_code_version(repo_dir=tmp_path)
    assert code_ver == {"package": PACKAGE_VERSION, "git_commit": None, "git_dirty": None}

    paths = write_run_outputs(
        output_dir=tmp_path / "out",
        cases=[],
        findings=[],
        sanitizer=Sanitizer(),
        metadata={
            "openapi_path": str(tmp_path / "does-not-exist.json"),
            "state_reset": {"status": "RESET_PERFORMED", "snapshot": "clean-db-v1"},
        },
    )

    manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))
    report = paths["report"].read_text(encoding="utf-8")

    assert manifest["openapi_sha256"] is None
    assert f"- **OpenAPI SHA-256:** `{NOT_RECORDED}`\n" in report
    assert manifest["code_version"] == {"package": PACKAGE_VERSION, "git_commit": None, "git_dirty": None}
    assert f"- **Code version:** `{PACKAGE_VERSION}` (`git unavailable`)\n" in report
    assert manifest["state_reset"]["status"] == "RESET_PERFORMED"
    assert manifest["state_reset"]["recorded"] is True
    assert manifest["state_reset"]["snapshot"] == "clean-db-v1"
    assert "- **State reset:** `RESET_PERFORMED`\n" in report


def test_provenance_redacts_secrets_and_keeps_legacy_render_markdown_compatible(
    tmp_path: Path,
) -> None:
    secret = "tok_benchmark_secret_123456"
    paths = write_run_outputs(
        output_dir=tmp_path / "out",
        cases=[],
        findings=[],
        sanitizer=Sanitizer([secret]),
        metadata={
            "target_base_url": "http://127.0.0.1:3101",
            "state_reset": f"reset failed with Bearer {secret}",
        },
    )

    for artifact in paths.values():
        text = artifact.read_text(encoding="utf-8")
        assert secret not in text
    assert REDACTED in paths["manifest"].read_text(encoding="utf-8")

    # Direct callers of render_markdown_report with legacy minimal metadata still work cleanly
    legacy_md = render_markdown_report(
        findings=[],
        cases=[],
        metadata={"target_base_url": "http://legacy.local", "timestamp_utc": "2026-12-11T00:00:00+00:00"},
        sanitizer=Sanitizer(),
    )
    assert "# falsifyREST v2 — Scan Report" in legacy_md
    assert "## Verdict Summary" in legacy_md
    assert "## Official Findings" in legacy_md


@pytest.mark.skipif(
    not (SAVED_V2_MEMOS_DIR / "manifest.json").is_file(),
    reason="Saved v2 Memos benchmark artifacts not present on this machine",
)
def test_offline_replay_of_saved_v2_memos_report_enriches_provenance_compatibly(
    tmp_path: Path,
) -> None:
    """Offline check over saved v2 Memos artifacts: preserves legacy keys & adds missing provenance."""
    saved_manifest = json.loads((SAVED_V2_MEMOS_DIR / "manifest.json").read_text(encoding="utf-8"))
    saved_findings_raw = json.loads((SAVED_V2_MEMOS_DIR / "findings.json").read_text(encoding="utf-8"))
    saved_results_raw = json.loads((SAVED_V2_MEMOS_DIR / "results.json").read_text(encoding="utf-8"))

    # Reconstruct typed objects strictly from saved sanitized JSON (no HTTP, no credentials)
    cases = [
        CaseResult(
            case_id=r["case_id"],
            operation=r["operation"],
            tester=r["tester"],
            owner=r.get("owner"),
            resource_id=r.get("resource_id"),
            verdict=Verdict(r["verdict"]),
            reason=r["reason"],
            violation_basis=ViolationBasis(r["violation_basis"]) if r.get("violation_basis") else None,
            evidence_tier=EvidenceTier(r["evidence_tier"]) if r.get("evidence_tier") else None,
            anchors=[
                Anchor(
                    kind=a["kind"],
                    source=ScopeEvidenceSource(a["source"]) if a.get("source") else None,
                    operation=a["operation"],
                    actor=a["actor"],
                    statuses=tuple(a.get("statuses") or ()),
                    detail=a.get("detail", ""),
                )
                for a in (r.get("anchors") or [])
            ],
            measurements=r.get("measurements") or {},
            confidence=int(r.get("confidence", 0)),
        )
        for r in saved_results_raw
    ]
    findings = [
        Finding(
            finding_id=f["finding_id"],
            title=f["title"],
            operation=f["operation"],
            tester=f["tester"],
            owner=f.get("owner"),
            verdict=Verdict(f["verdict"]),
            violation_basis=ViolationBasis(f["violation_basis"]),
            evidence_tier=EvidenceTier(f["evidence_tier"]),
            confidence=int(f["confidence"]),
            case_ids=list(f.get("case_ids") or []),
            anchors=[
                Anchor(
                    kind=a["kind"],
                    source=ScopeEvidenceSource(a["source"]) if a.get("source") else None,
                    operation=a["operation"],
                    actor=a["actor"],
                    statuses=tuple(a.get("statuses") or ()),
                    detail=a.get("detail", ""),
                )
                for a in (f.get("anchors") or [])
            ],
            summary=f.get("summary", ""),
        )
        for f in saved_findings_raw
    ]

    legacy_meta = {k: v for k, v in saved_manifest.items() if k not in ("case_count", "finding_count", "artifacts")}
    paths = write_run_outputs(
        output_dir=tmp_path / "replayed-v2-memos",
        cases=cases,
        findings=findings,
        sanitizer=Sanitizer(),
        metadata=legacy_meta,
    )

    new_manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))
    new_report = paths["report"].read_text(encoding="utf-8")

    # All legacy keys remain intact
    for key in (
        "timestamp_utc",
        "target_base_url",
        "openapi_path",
        "actor_count",
        "seed_count",
        "stopped_early",
        "budget",
        "deadline",
        "case_count",
        "finding_count",
    ):
        assert new_manifest[key] == saved_manifest[key]

    # Newly added provenance fields are populated
    assert new_manifest["state_reset"]["status"] == NOT_RECORDED
    assert new_manifest["state_reset"]["recorded"] is False
    assert new_manifest["code_version"]["package"] == PACKAGE_VERSION
    assert "- **Run status:** Stopped early (`BUDGET_EXHAUSTED`)\n" in new_report
    assert f"- **State reset:** `{NOT_RECORDED}`\n" in new_report

    # When the referenced OpenAPI spec exists locally, confirm openapi_sha256 equals its exact SHA-256
    spec_on_disk = Path(saved_manifest["openapi_path"])
    if spec_on_disk.is_file():
        expected_disk_sha = hashlib.sha256(spec_on_disk.read_bytes()).hexdigest()
        assert new_manifest["openapi_sha256"] == expected_disk_sha
        assert f"- **OpenAPI SHA-256:** `{expected_disk_sha}`\n" in new_report
