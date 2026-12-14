"""Offline ablation of the intent-resolution step (C2) on recorded v2 runs.

Three verdict rules are applied to the same recorded cases (no new requests):
  * ours            the verdicts the pipeline wrote (refusal anchor AND every allowed hypothesis refuted,
                    or a direct anchor);
  * anchor_only     C1 alone: a cross-actor effect with any strong refusal anchor is VIOLATED, whatever
                    hypotheses are still alive (this also drops the DESIGNED_PUBLIC exoneration);
  * default_private every cross-actor effect is VIOLATED (the RESTler / BACScan assumption).
Cases produced by the global oracles (no grid measurements) keep their recorded verdict in every rule.

For each rule it prints the strict / lenient GT score and the VIOLATED endpoints split by label, and it
writes the endpoints that ``ours`` does not report but another rule does (the exonerations to label) as CSV.

  python benchmarks/intent_ablation.py --runs C:/falsifyREST-runs/v2-dev9-r6 --out <dir>
"""
from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import score_strict  # noqa: E402

STRONG = {
    "LISTING_EXCLUSION",
    "SERVER_REFUSAL",
    "CROSS_CHANNEL_DENIAL",
    "STATE_RESTRICTION",
    "REVOKED_ACCESS_PERSISTS",
    "FIELD_CHANNEL_DENIAL",
}
ALLOWED = {"TENANT_SHARED", "ROLE_ENTITLED", "FIELD_PRIVATE", "PUBLIC"}
RULES = ("ours", "anchor_only", "default_private")


def _is_grid(case: dict) -> bool:
    return "primary_outcome" in (case.get("measurements") or {})


def _effect(case: dict) -> bool:
    return (case.get("measurements") or {}).get("primary_outcome") == "SHOWN"


def _strong(case: dict) -> list[dict]:
    return [a for a in case.get("anchors") or [] if a.get("source") in STRONG]


def apply_rule(case: dict, rule: str) -> str:
    verdict = case.get("verdict")
    if rule == "ours" or not _is_grid(case) or verdict == "VIOLATED":
        return verdict
    if not _effect(case):
        return verdict
    if rule == "default_private":
        return "VIOLATED"
    return "VIOLATED" if _strong(case) else verdict


def _rewrite(results: list[dict], rule: str) -> list[dict]:
    out = []
    for c in results:
        v = apply_rule(c, rule)
        out.append(c if v == c.get("verdict") else {**c, "verdict": v})
    return out


def _score(lab: str, art: Path, results: list[dict], rule: str, gt_rows: list[dict], tmp: Path) -> dict:
    d = tmp / lab / rule
    d.mkdir(parents=True, exist_ok=True)
    (d / "results.json").write_text(json.dumps(_rewrite(results, rule)), encoding="utf-8")
    cfg = art / "config.yaml" if (art / "config.yaml").exists() else art.parent / "config.yaml"
    shutil.copy(cfg, d / "config.yaml")
    return score_strict.score_lab(lab, d, gt_rows)


def _labels(gt_rows: list[dict], lab: str) -> dict[tuple[str, str], str]:
    labels: dict[tuple[str, str], str] = {}
    for r in gt_rows:
        if r["lab"] != lab:
            continue
        for e in r["endpoints"]:
            key = tuple(e)
            status = "gt_bug" if r["status"] == "valid" else r["status"]
            if status == "gt_bug" or key not in labels:
                labels[key] = status
    return labels


def _exonerations(lab: str, results: list[dict], gt_rows: list[dict]) -> list[dict]:
    """Endpoints a looser rule reports and ``ours`` does not, with the evidence behind ours."""
    labels = _labels(gt_rows, lab)
    by_rule: dict[str, set] = {r: set() for r in RULES}
    cases_by_key: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for c in results:
        key = score_strict.op_key(c["operation"])
        for rule in RULES:
            if apply_rule(c, rule) == "VIOLATED":
                by_rule[rule].add(key)
        if _is_grid(c) and _effect(c) and c.get("verdict") != "VIOLATED":
            cases_by_key[key].append(c)
    rows = []
    for key in sorted((by_rule["anchor_only"] | by_rule["default_private"]) - by_rule["ours"]):
        cs = cases_by_key.get(key, [])
        alive = sorted({h for c in cs for h in c["measurements"].get("alive_hypotheses") or [] if h in ALLOWED})
        anchored = [c for c in cs if _strong(c)]
        rows.append({
            "lab": lab,
            "endpoint": f"{key[0]} {key[1]}",
            "reported_by": "anchor_only+default_private" if key in by_rule["anchor_only"] else "default_private",
            "gt_label": labels.get(key, "unlabelled"),
            "our_verdicts": ";".join(sorted({f"{c['verdict']}:{c['reason']}" for c in cs})),
            "testers": ";".join(sorted({f"{c['owner']}->{c['tester']}" for c in cs})),
            "alive_allowed": ";".join(alive),
            "anchors": ";".join(sorted({f"{a['source']}@{a.get('operation', '')}" for c in anchored for a in _strong(c)})),
            "max_cells_measured": max((c["measurements"].get("cells_measured") or 0 for c in cs), default=0),
            "same_tenant": any(c["measurements"].get("same_tenant") for c in cs),
        })
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--rep", default="rep1")
    args = ap.parse_args()
    gt = json.loads(score_strict.GT_PATH.read_text(encoding="utf-8"))
    gt_rows = gt["rows"] if isinstance(gt, dict) else gt
    args.out.mkdir(parents=True, exist_ok=True)
    summary, exon = [], []
    with tempfile.TemporaryDirectory() as tmp:
        for lab_dir in sorted(p for p in args.runs.iterdir() if (p / args.rep / "artifacts" / "results.json").exists()):
            lab, art = lab_dir.name, lab_dir / args.rep / "artifacts"
            results = json.loads((art / "results.json").read_text(encoding="utf-8"))
            entry = {"lab": lab}
            for rule in RULES:
                s = _score(lab, art, results, rule, gt_rows, Path(tmp))
                entry[rule] = {k: s[k] for k in ("valid_rows", "strict_tp", "lenient_tp", "strict_ids",
                                                 "reported_endpoints", "violated_endpoints")}
            summary.append(entry)
            exon.extend(_exonerations(lab, results, gt_rows))
    (args.out / "intent-ablation.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    with (args.out / "exonerations.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(exon[0]) if exon else ["lab"])
        w.writeheader()
        w.writerows(exon)
    _print(summary, exon)


def _print(summary: list[dict], exon: list[dict]) -> None:
    print(f"{'lab':10} " + " | ".join(f"{r:>34}" for r in RULES))
    print(f"{'':10} " + " | ".join(f"{'strict lenient viol lbl_fp unlab':>34}" for _ in RULES))
    tot = defaultdict(lambda: defaultdict(int))
    for e in summary:
        cells = []
        for r in RULES:
            s = e[r]
            rep = s["reported_endpoints"]
            vals = (s["strict_tp"], s["lenient_tp"], s["violated_endpoints"],
                    rep.get("labelled_not_a_bug", 0), rep.get("unlabelled", 0))
            for k, v in zip(("strict", "lenient", "viol", "fp", "unlab"), vals, strict=True):
                tot[r][k] += v
            cells.append(f"{vals[0]:>6} {vals[1]:>7} {vals[2]:>4} {vals[3]:>6} {vals[4]:>5}")
        print(f"{e['lab']:10} " + " | ".join(f"{c:>34}" for c in cells))
    print(f"{'TOTAL':10} " + " | ".join(
        f"{tot[r]['strict']:>6} {tot[r]['lenient']:>7} {tot[r]['viol']:>4} {tot[r]['fp']:>6} {tot[r]['unlab']:>5}"
        for r in RULES))
    for rule in ("anchor_only", "default_private"):
        mine = [x for x in exon if rule in x["reported_by"]]
        by = defaultdict(int)
        for x in mine:
            by[x["gt_label"]] += 1
        print(f"\nendpoints {rule} reports and ours does not: {len(mine)} {dict(by)}")


if __name__ == "__main__":
    main()
