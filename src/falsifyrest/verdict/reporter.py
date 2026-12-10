"""Sanitized persistence of findings.json, results.json, report.md, and manifest.json."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from falsifyrest.substrate.models import CaseResult, EvidenceTier, Finding, Verdict
from falsifyrest.substrate.sanitizer import Sanitizer


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
        f"- **Total Cases:** `{len(cases)}` | **Official Findings (`VIOLATED`):** `{len(findings)}`",
        "",
        "## Verdict Summary",
        "",
        "| Verdict | Count |",
        "|---|---:|",
    ]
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

    meta = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **(metadata or {}),
    }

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
