"""Precision of reported endpoints and correctness of exonerations, from consensus labels plus GT.

    PYTHONPATH=src python benchmarks/labels/label_metrics.py --runs C:/falsifyREST-runs/v2-dev9-r8 --key KEY.json
A reported endpoint is right if it is a GT bug or any of its pairs is labelled LOI by consensus; an exonerated pair
is right if consensus says KHONG_LOI, wrong if LOI, or if it is the GT attacker's pair on a GT endpoint
that no other pair caught.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

import score_strict  # noqa: E402


def consensus(key_path: Path) -> dict[tuple[str, str, str], str]:
    key = {str(k["stt"]): k for k in json.loads(key_path.read_text(encoding="utf-8"))}
    with (HERE / "nhan-dong-thuan.csv").open(encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    return {(key[r["stt"]]["lab"], key[r["stt"]]["operation"], key[r["stt"]]["tester"]): r["dong_thuan"] for r in rows}


def _gt_ops(gt: list[dict], lab: str) -> set[str]:
    return {score_strict.op_key(f"{m} {p}") for r in gt if r["lab"] == lab for m, p in r["endpoints"]}


def lab_metrics(lab: str, results: list[dict], gt_ops: set[str], labels: dict) -> tuple[Counter, Counter]:
    reported: dict[str, set[str]] = defaultdict(set)
    caught = {c["operation"] for c in results if c["verdict"] == "VIOLATED"}
    exon = Counter()
    for c in results:
        op, label = c["operation"], labels.get((lab, c["operation"], c["tester"]))
        in_gt = score_strict.op_key(op) in gt_ops
        if c["verdict"] == "VIOLATED":
            reported[op].add("GT" if in_gt else (label or "NOLABEL"))
        elif c["verdict"] == "REFUTED" and c["reason"].startswith("ALLOWED_INTENT_SUPPORTED"):
            if in_gt:
                exon["gt_endpoint_" + ("caught_elsewhere" if op in caught else "missed")] += 1
            else:
                exon[label or "NOLABEL"] += 1
    prec = Counter()
    for kinds in reported.values():
        prec[next(k for k in ("GT", "LOI", "LECH", "CHUA_RO", "NOLABEL", "KHONG_LOI") if k in kinds)] += 1
    return prec, exon


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=Path, required=True)
    ap.add_argument("--key", type=Path, required=True)
    args = ap.parse_args()
    gt = json.loads(score_strict.GT_PATH.read_text(encoding="utf-8"))
    gt = gt["rows"] if isinstance(gt, dict) else gt
    labels = consensus(args.key)
    total_p, total_e = Counter(), Counter()
    for lab_dir in sorted(p for p in args.runs.iterdir() if (p / "rep1/artifacts/results.json").exists()):
        results = json.loads((lab_dir / "rep1/artifacts/results.json").read_text(encoding="utf-8"))
        p, e = lab_metrics(lab_dir.name, results, _gt_ops(gt, lab_dir.name), labels)
        print(f"{lab_dir.name:10} reported {dict(p)}  exonerated {dict(e)}")
        total_p += p
        total_e += e
    right = total_p["GT"] + total_p["LOI"]
    decided = right + total_p["KHONG_LOI"]
    print("TOTAL reported endpoints", dict(total_p))
    print(f"precision on decided {right}/{decided} = {right / decided:.3f}; counting every undecided as FP "
          f"{right}/{sum(total_p.values())} = {right / sum(total_p.values()):.3f}")
    print("TOTAL exonerated pairs", dict(total_e))


if __name__ == "__main__":
    main()
