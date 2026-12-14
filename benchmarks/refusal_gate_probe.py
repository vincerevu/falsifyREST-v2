"""Offline: is each refusal anchor of a VIOLATED case object-discriminating, or a function-level gate?

A refusal says something about *this object* only if the same actor got a 2xx on the same operation for some
other object; if the actor never succeeded on that operation, the refusal is a route gate (BFLA-style) and the
object being shown elsewhere is not a scope inconsistency.

    PYTHONPATH=src python benchmarks/refusal_gate_probe.py --runs C:/falsifyREST-runs/v2-dev9-r6 [--labs ...]
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import score_strict

REFUSAL_SOURCES = {"CROSS_CHANNEL_DENIAL", "SERVER_REFUSAL"}


def succeeded_ops(requests: Path) -> dict[str, set[str]]:
    ok: dict[str, set[str]] = defaultdict(set)
    with requests.open(encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            if 200 <= int(r.get("status") or 0) < 300:
                ok[r["actor"]].add(r["op"])
    return ok


def classify(case: dict, ok: dict[str, set[str]]) -> str:
    anchors = [a for a in case.get("anchors") or [] if a.get("source") in REFUSAL_SOURCES]
    if not anchors:
        return "no-refusal-anchor"
    gated = [a for a in anchors if a.get("operation") not in ok.get(a.get("actor") or "", set())]
    return "all-gated" if len(gated) == len(anchors) else "discriminating"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=Path, required=True)
    ap.add_argument("--labs", nargs="*")
    args = ap.parse_args()
    gt = json.loads(score_strict.GT_PATH.read_text(encoding="utf-8"))
    gt = gt["rows"] if isinstance(gt, dict) else gt
    for lab_dir in sorted(p for p in args.runs.iterdir() if p.is_dir()):
        if args.labs and lab_dir.name not in args.labs:
            continue
        art = lab_dir / "rep1" / "artifacts"
        if not (art / "results.json").exists():
            continue
        ok = succeeded_ops(art / "requests.jsonl")
        gt_ops = {score_strict.op_key(f"{m} {p}") for r in gt if r["lab"] == lab_dir.name for m, p in r["endpoints"]}
        by_ep: dict[str, set[str]] = defaultdict(set)
        for c in json.loads((art / "results.json").read_text(encoding="utf-8")):
            if c["verdict"] == "VIOLATED":
                by_ep[c["operation"]].add(classify(c, ok))
        for op, kinds in sorted(by_ep.items()):
            if kinds == {"all-gated"}:
                tag = "GT" if score_strict.op_key(op) in gt_ops else "--"
                print(f"{lab_dir.name:10} {tag} {op}")


if __name__ == "__main__":
    main()
