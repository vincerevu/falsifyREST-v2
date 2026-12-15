"""Strict per-row scoring of v2 runs against benchmarks/gt/dev9.json.

A ground-truth row counts as found only when a VIOLATED case on one of its endpoints shows the row's own effect:
  * NOAUTH rows need an anonymous tester;
  * SESSION rows need revoked-credential evidence (a lifecycle case whose anchor is REVOKED_ACCESS_PERSISTS),
    and a lifecycle case never credits any other row;
  * write and delete rows (other than FIELD_EXPOSURE) are not credited by a disclosure (SUBJECT_SCOPE) case;
  * rows with requires_any_evidence need one of those evidence tags (field:<name>, deleted, response_leak, ...).
The actor-aware strict score also needs the VIOLATED case's tester to hold the row's attacker standing (the row's
``attackers``, configured actor names from gt/attackers.py); a row whose attackers is null is not constrained.
The lenient score (method + path only, as in the earlier scripts) is printed next to it for comparison.

  python benchmarks/score_strict.py <lab>=<artifacts dir> [<lab>=<artifacts dir> ...] [--json out.json]
      [--gt benchmarks/gt/heldout_v3.json] [--with-suspected]

--with-suspected also credits SUSPECTED cases (the review tier), under the same per-row rules.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

GT_PATH = Path(__file__).parent / "gt" / "dev9.json"
REVOKED_SOURCE = "REVOKED_ACCESS_PERSISTS"


def normalize_template(path: str) -> str:
    path = str(path or "").split("?", 1)[0].strip()
    path = re.sub(r"\{[^}/]*\}", "{}", path)
    return path.rstrip("/") if len(path) > 1 else path


def op_key(operation: str) -> tuple[str, str]:
    method, _, path = operation.partition(" ")
    return method.upper(), normalize_template(path)


def case_tags(case: dict, anonymous: set[str]) -> dict:
    m = case.get("measurements") or {}
    anchors = case.get("anchors") or []
    return {
        "evidence": set(m.get("evidence") or ()),
        "revoked": any(a.get("source") == REVOKED_SOURCE or a.get("kind") == REVOKED_SOURCE for a in anchors),
        "disclosure": case.get("violation_basis") == "SUBJECT_SCOPE",
        "anonymous": case.get("tester") in anonymous,
        "tester": case.get("tester"),
    }


def row_matched(row: dict, cases: list[dict], *, actor_aware: bool = False) -> bool:
    if actor_aware and row.get("attackers") is not None:
        cases = [c for c in cases if c["tester"] in row["attackers"]]
    cat = row["category"]
    if cat == "SESSION":
        cases = [c for c in cases if c["revoked"]]
        return bool(cases) if not row["requires_any_evidence"] else _has_evidence(row, cases)
    cases = [c for c in cases if not c["revoked"]]
    if cat == "NOAUTH":
        cases = [c for c in cases if c["anonymous"]]
    writes = {m for m, _ in row["endpoints"]} - {"GET", "HEAD"}
    if writes and cat != "FIELD_EXPOSURE":
        cases = [c for c in cases if not c["disclosure"]]
    if not cases:
        return False
    return _has_evidence(row, cases) if row["requires_any_evidence"] else True


def _has_evidence(row: dict, cases: list[dict]) -> bool:
    wanted = set(row["requires_any_evidence"])
    if "revoked_access" in wanted and any(c["revoked"] for c in cases):
        return True
    return any(wanted & c["evidence"] for c in cases)


def _spec_ops(config_path: Path) -> set[tuple[str, str]] | None:
    try:
        import yaml
        cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        spec = json.loads(Path(cfg["target"]["openapi"]).read_text(encoding="utf-8"))
    except Exception:
        return None
    return {(m.upper(), normalize_template(p)) for p, item in (spec.get("paths") or {}).items()
            for m in item if m.lower() in {"get", "post", "put", "patch", "delete", "head"}}


def score_lab(lab: str, art: Path, gt_rows: list[dict], *, with_suspected: bool = False) -> dict:
    results = json.loads((art / "results.json").read_text(encoding="utf-8"))
    config = art / "config.yaml" if (art / "config.yaml").exists() else art.parent / "config.yaml"
    anonymous = {"anonymous"}
    try:
        import yaml
        cfg = yaml.safe_load(config.read_text(encoding="utf-8"))
        anonymous |= {a["name"] for a in cfg.get("actors") or [] if a.get("anonymous")}
    except Exception:
        pass
    spec = _spec_ops(config)
    tested = {op_key(c["operation"]) for c in results}
    violated: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for c in results:
        if c.get("verdict") == "VIOLATED" or (with_suspected and c.get("verdict") == "SUSPECTED"):
            violated[op_key(c["operation"])].append(case_tags(c, anonymous))

    rows = [r for r in gt_rows if r["lab"] == lab]
    valid = [r for r in rows if r["status"] == "valid"]
    strict, strict_actor, lenient, fn = [], [], [], Counter()
    fn_rows = {}
    for r in valid:
        keys = [tuple(e) for e in r["endpoints"]]
        cases = [c for k in keys for c in violated.get(k, [])]
        if any(k in violated for k in keys):
            lenient.append(r["id"])
        if row_matched(r, cases, actor_aware=True):
            strict_actor.append(r["id"])
        if row_matched(r, cases):
            strict.append(r["id"])
            continue
        if spec is not None and not any(k in spec for k in keys):
            reason = "ENDPOINT_NOT_IN_SPEC"
        elif not any(k in tested for k in keys):
            reason = "NO_CASE"
        elif not cases:
            reason = "TESTED_NOT_VIOLATED"
        else:
            reason = "VIOLATED_BUT_ROW_EFFECT_NOT_SHOWN"
        fn[reason] += 1
        fn_rows[r["id"]] = reason

    gt_keys = {tuple(e) for r in valid for e in r["endpoints"]}
    fp_labels = {}
    for r in rows:
        if r["status"] == "not_a_bug":
            for e in r["endpoints"]:
                fp_labels[tuple(e)] = r.get("testers")
    absent_keys = {tuple(e) for r in rows if r["status"] == "absent_at_tag" for e in r["endpoints"]}
    reported = Counter()
    for key, cases in violated.items():
        if key in gt_keys:
            reported["on_gt_endpoint"] += 1
        elif key in fp_labels and (fp_labels[key] is None
                                   or any(("anonymous" if c["anonymous"] else "authenticated") in fp_labels[key]
                                          for c in cases)):
            reported["labelled_not_a_bug"] += 1
        elif key in absent_keys:
            reported["on_absent_row_endpoint"] += 1
        else:
            reported["unlabelled"] += 1
    return {"lab": lab, "valid_rows": len(valid), "strict_tp": len(strict), "lenient_tp": len(lenient),
            "strict_ids": sorted(strict), "strict_actor_tp": len(strict_actor),
            "strict_actor_ids": sorted(strict_actor), "lenient_only_ids": sorted(set(lenient) - set(strict)),
            "fn_reasons": dict(fn), "fn_rows": fn_rows, "reported_endpoints": dict(reported),
            "violated_endpoints": len(violated)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", help="lab=artifacts_dir")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--gt", type=Path, default=GT_PATH)
    ap.add_argument("--with-suspected", action="store_true")
    a = ap.parse_args()
    gt = json.loads(a.gt.read_text(encoding="utf-8"))["rows"]
    out = []
    for spec in a.runs:
        lab, _, path = spec.partition("=")
        out.append(score_lab(lab, Path(path), gt, with_suspected=a.with_suspected))
    tot = Counter()
    print(f"{'lab':10s} {'strict':>8s} {'actor':>8s} {'lenient':>8s}  reported(gt/notbug/unlab)  FN reasons")
    for r in out:
        rep = r["reported_endpoints"]
        print(f"{r['lab']:10s} {r['strict_tp']:3d}/{r['valid_rows']:<4d} {r['strict_actor_tp']:3d}/{r['valid_rows']:<4d}"
              f" {r['lenient_tp']:3d}/{r['valid_rows']:<4d}"
              f"  {rep.get('on_gt_endpoint', 0):3d}/{rep.get('labelled_not_a_bug', 0):2d}/{rep.get('unlabelled', 0):3d}"
              f"          {r['fn_reasons']}")
        for k in ("valid_rows", "strict_tp", "strict_actor_tp", "lenient_tp"):
            tot[k] += r[k]
    print(f"{'TOTAL':10s} {tot['strict_tp']:3d}/{tot['valid_rows']:<4d} {tot['strict_actor_tp']:3d}/{tot['valid_rows']:<4d}"
          f" {tot['lenient_tp']:3d}/{tot['valid_rows']:<4d}")
    if a.json:
        a.json.write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
