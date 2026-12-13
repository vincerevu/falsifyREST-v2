"""Sanitized persistence of findings.json, results.json, report.md, and manifest.json."""
from __future__ import annotations

import hashlib
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from falsifyrest import __version__ as PACKAGE_VERSION
from falsifyrest.substrate.models import CaseResult, EvidenceTier, Finding, Verdict
from falsifyrest.substrate.sanitizer import Sanitizer

NOT_RECORDED = "NOT_RECORDED"
_DEFAULT_STATE_RESET_DETAIL = "Target state reset was not recorded before this run."


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_openapi_sha256(metadata: dict[str, Any]) -> str | None:
    """Return explicit ``openapi_sha256`` or compute SHA-256 of ``openapi_path`` if readable."""
    existing = metadata.get("openapi_sha256")
    if isinstance(existing, str) and existing.strip():
        return existing.strip()
    raw_path = metadata.get("openapi_path")
    if not raw_path:
        return None
    try:
        path = Path(str(raw_path))
        if path.is_file():
            return _sha256_file(path)
    except OSError:
        return None
    return None


def detect_code_version(repo_dir: Path | None = None) -> dict[str, Any]:
    """Best-effort detection of package version and git revision (offline, no failure if git absent)."""
    cwd = repo_dir if repo_dir is not None else Path(__file__).resolve().parents[3]
    git_commit: str | None = None
    git_dirty: bool | None = None
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if head.returncode == 0 and head.stdout.strip():
            git_commit = head.stdout.strip()
            status = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if status.returncode == 0:
                git_dirty = bool(status.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "package": PACKAGE_VERSION,
        "git_commit": git_commit,
        "git_dirty": git_dirty,
    }


def _normalize_code_version(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return {
            "package": raw.get("package") or PACKAGE_VERSION,
            "git_commit": raw.get("git_commit"),
            "git_dirty": raw.get("git_dirty"),
        }
    if isinstance(raw, str) and raw.strip():
        return {
            "package": PACKAGE_VERSION,
            "git_commit": raw.strip(),
            "git_dirty": None,
        }
    return detect_code_version()


def _normalize_state_reset(raw: Any) -> dict[str, Any]:
    """Explicitly mark target reset state as ``NOT_RECORDED`` whenever no reset data is supplied."""
    if raw is None or raw == "" or raw == {}:
        return {
            "status": NOT_RECORDED,
            "recorded": False,
            "detail": _DEFAULT_STATE_RESET_DETAIL,
        }
    if isinstance(raw, str):
        cleaned = raw.strip()
        is_recorded = cleaned.upper() != NOT_RECORDED
        return {
            "status": cleaned if cleaned else NOT_RECORDED,
            "recorded": is_recorded,
            "detail": cleaned if is_recorded else _DEFAULT_STATE_RESET_DETAIL,
        }
    if isinstance(raw, dict):
        # A dict that describes the reset (any key besides status/recorded/detail) records it.
        described = any(k not in ("status", "recorded", "detail") and raw[k] not in (None, "") for k in raw)
        default_status = "RECORDED" if described else NOT_RECORDED
        status = str(raw.get("status") or default_status).strip() or default_status
        recorded = bool(raw["recorded"]) if "recorded" in raw else (status.upper() != NOT_RECORDED)
        normalized = dict(raw)
        normalized["status"] = status
        normalized["recorded"] = recorded
        normalized.setdefault("detail", _DEFAULT_STATE_RESET_DETAIL if not recorded else status)
        return normalized
    return {
        "status": NOT_RECORDED,
        "recorded": False,
        "detail": _DEFAULT_STATE_RESET_DETAIL,
    }


def _enrich_provenance_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Fill benchmark provenance defaults while preserving all caller-supplied legacy keys."""
    meta: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        **(metadata or {}),
    }
    meta["openapi_sha256"] = _resolve_openapi_sha256(meta)
    meta["code_version"] = _normalize_code_version(meta.get("code_version"))
    meta["state_reset"] = _normalize_state_reset(meta.get("state_reset"))
    return meta


def _format_code_version_for_report(code_version: Any) -> str:
    if not isinstance(code_version, dict):
        return f"`{code_version}`"
    pkg = code_version.get("package") or PACKAGE_VERSION
    commit = code_version.get("git_commit")
    dirty = code_version.get("git_dirty")
    if isinstance(commit, str) and commit:
        short_sha = commit[:12]
        dirty_label = ", dirty" if dirty is True else (", clean" if dirty is False else "")
        return f"`{pkg}` (`{short_sha}`{dirty_label})"
    return f"`{pkg}` (`git unavailable`)"


def _format_state_reset_for_report(state_reset: Any) -> str:
    if isinstance(state_reset, dict):
        status = state_reset.get("status") or NOT_RECORDED
        return f"`{status}`"
    return f"`{state_reset or NOT_RECORDED}`"


def render_markdown_report(
    *,
    findings: list[Finding],
    cases: list[CaseResult],
    metadata: dict[str, Any],
    sanitizer: Sanitizer,
) -> str:
    """Render a clean, human-readable Markdown scan report."""
    verdict_counts: dict[str, int] = {v.value: 0 for v in Verdict}
    for c in cases:
        verdict_counts[c.verdict.value] = verdict_counts.get(c.verdict.value, 0) + 1

    tier_counts: dict[str, int] = {t.value: 0 for t in EvidenceTier}
    for f in findings:
        tier_counts[f.evidence_tier.value] = tier_counts.get(f.evidence_tier.value, 0) + 1

    lines: list[str] = [
        "# falsifyREST v2 — Scan Report",
        "",
        f"- **Target:** `{metadata.get('target_base_url', 'unknown')}`",
        f"- **Timestamp (UTC):** `{metadata.get('timestamp_utc', '')}`",
        f"- **HTTP Requests:** `{metadata.get('budget', {}).get('used', 0)}` / `{metadata.get('budget', {}).get('limit', 0)}`",
    ]
    if "stopped_early" in metadata:
        stop_reason = metadata["stopped_early"]
        status = "Completed" if stop_reason is None else f"Stopped early (`{stop_reason}`)"
        lines.append(f"- **Run status:** {status}")
    if "seed_count" in metadata:
        lines.append(f"- **Seeds acquired:** `{metadata['seed_count']}`")
    if "openapi_sha256" in metadata:
        oa_hash = metadata["openapi_sha256"]
        lines.append(f"- **OpenAPI SHA-256:** `{oa_hash}`" if oa_hash else f"- **OpenAPI SHA-256:** `{NOT_RECORDED}`")
    if "code_version" in metadata:
        lines.append(f"- **Code version:** {_format_code_version_for_report(metadata['code_version'])}")
    if "state_reset" in metadata:
        lines.append(f"- **State reset:** {_format_state_reset_for_report(metadata['state_reset'])}")
    lines.extend(
        [
            f"- **Total Cases:** `{len(cases)}` | **Official Findings (`VIOLATED`):** `{len(findings)}`",
            "",
            "## Verdict Summary",
            "",
            "| Verdict | Count |",
            "|---|---:|",
        ]
    )
    for v_name, count in verdict_counts.items():
        lines.append(f"| `{v_name}` | {count} |")

    lines.extend(
        [
            "",
            "## Findings by Evidence Tier",
            "",
            "| Evidence Tier | Findings |",
            "|---|---:|",
        ]
    )
    for t_name, count in tier_counts.items():
        lines.append(f"| `{t_name}` | {count} |")

    ablation = metadata.get("ablation_summary")
    if isinstance(ablation, dict) and ablation:
        lines.extend(
            [
                "",
                "## Oracle Ablation Summary",
                "",
                "| Oracle | Positive Cases | Unique Endpoints |",
                "|---|---:|---:|",
            ]
        )
        for oracle_name, stats in ablation.items():
            if isinstance(stats, dict):
                lines.append(
                    f"| `{oracle_name}` | {stats.get('positive_cases', 0)} | {stats.get('unique_endpoints', 0)} |"
                )

    lines.extend(["", "## Official Findings", ""])
    if not findings:
        lines.append("_No confirmed `VIOLATED` findings._")
    else:
        lines.extend(
            [
                "| ID | Operation | Tester | Basis | Tier | Confidence | Anchor |",
                "|---|---|---|---|---|---:|---|",
            ]
        )
        for f in findings:
            anchor_txt = "; ".join(
                f"{a.kind}({a.source.value if a.source else 'SPEC'}@{a.operation})" for a in f.anchors
            ) or "-"
            lines.append(
                f"| `{f.finding_id}` | `{f.operation}` | `{f.tester}` | `{f.violation_basis.value}` "
                f"| `{f.evidence_tier.value}` | {f.confidence} | {anchor_txt} |"
            )

    suspected = [c for c in cases if c.verdict == Verdict.SUSPECTED]
    lines.extend(["", "## Suspected Cases (Manual Review)", ""])
    if not suspected:
        lines.append("_None._")
    else:
        lines.extend(
            [
                "| Case ID | Operation | Tester | Reason | Confidence |",
                "|---|---|---|---|---:|",
            ]
        )
        for c in suspected:
            lines.append(f"| `{c.case_id}` | `{c.operation}` | `{c.tester}` | `{c.reason}` | {c.confidence} |")

    unresolved = [c for c in cases if c.verdict == Verdict.UNRESOLVED]
    if unresolved:
        reason_counts: dict[str, int] = {}
        for c in unresolved:
            reason_counts[c.reason] = reason_counts.get(c.reason, 0) + 1
        lines.extend(
            [
                "",
                "## Unresolved Reasons Summary",
                "",
                "| Reason | Count |",
                "|---|---:|",
            ]
        )
        for reason, count in sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"| `{reason}` | {count} |")

    raw_md = "\n".join(lines) + "\n"
    return sanitizer.sanitize_text(raw_md)


def write_run_outputs(
    *,
    output_dir: str | Path,
    cases: list[CaseResult],
    findings: list[Finding],
    sanitizer: Sanitizer,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Persist sanitized ``findings.json``, ``results.json``, ``report.md``, and ``manifest.json``."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    meta = _enrich_provenance_metadata(metadata)

    findings_path = out / "findings.json"
    results_path = out / "results.json"
    report_path = out / "report.md"
    manifest_path = out / "manifest.json"

    findings_path.write_text(sanitizer.dumps(findings, indent=2) + "\n", encoding="utf-8")
    results_path.write_text(sanitizer.dumps(cases, indent=2) + "\n", encoding="utf-8")
    report_md = render_markdown_report(findings=findings, cases=cases, metadata=meta, sanitizer=sanitizer)
    report_path.write_text(report_md, encoding="utf-8")

    manifest = {
        **meta,
        "case_count": len(cases),
        "finding_count": len(findings),
        "artifacts": {
            "findings.json": _sha256_file(findings_path),
            "results.json": _sha256_file(results_path),
            "report.md": _sha256_file(report_path),
        },
    }
    manifest_path.write_text(sanitizer.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "findings": findings_path,
        "results": results_path,
        "report": report_path,
        "manifest": manifest_path,
    }
