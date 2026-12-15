"""Explain GT rows without any case: is the endpoint in the spec, was it ever probed, was it seeded.

usage: python benchmarks/diag_no_case.py --gt benchmarks/gt/dev9.json lab=<run>/<lab>/rep1 [...]
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score_strict import normalize_template  # noqa: E402

import yaml  # noqa: E402


def _spec(rep: Path) -> dict:
    cfg = yaml.safe_load((rep / "config.yaml").read_text(encoding="utf-8"))
    return json.loads(Path(cfg["target"]["openapi"]).read_text(encoding="utf-8"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gt", required=True)
    ap.add_argument("runs", nargs="+")
    a = ap.parse_args()
    gt = json.loads(Path(a.gt).read_text(encoding="utf-8"))
    rows = gt["rows"] if isinstance(gt, dict) else gt
    for run in a.runs:
        lab, _, path = run.partition("=")
        rep = Path(path)
        art = rep / "artifacts"
        spec = _spec(rep)
        ops = {}
        for p, item in (spec.get("paths") or {}).items():
            for m, op in item.items():
                if m.lower() in ("get", "post", "put", "patch", "delete") and isinstance(op, dict):
                    params = [*(item.get("parameters") or []), *(op.get("parameters") or [])]
                    ops[(m.upper(), normalize_template(p))] = (p, params, bool(op.get("requestBody")))
        cases = json.loads((art / "results.json").read_text(encoding="utf-8"))
        case_ops = collections.Counter(normalize_template(c["operation"].split(" ", 1)[1]) + "|" + c["operation"].split(" ", 1)[0] for c in cases)
        seeds = json.loads((art / "seeds.json").read_text(encoding="utf-8"))
        seed_ops = collections.Counter(normalize_template(s.get("operation_path") or "") for s in seeds)
        reqs: dict[tuple[str, str], collections.Counter] = collections.defaultdict(collections.Counter)
        with open(art / "requests.jsonl", encoding="utf-8") as fh:
            for line in fh:
                d = json.loads(line)
                if not d.get("op"):
                    continue
                m, p = d["op"].split(" ", 1)
                reqs[(m, normalize_template(p))][(d.get("tag"), d.get("status"))] += 1
        print(f"===== {lab}: {len(seeds)} seeds, {len(cases)} cases")
        for r in rows:
            if r["lab"] != lab or r.get("status") == "infeasible_ce":
                continue
            keys = [(m.upper(), normalize_template(p)) for m, p in r["endpoints"]]
            if any(case_ops.get(k[1] + "|" + k[0]) for k in keys):
                continue
            print(f"-- {r['id']} {r['category']} attackers={r.get('attackers')}")
            for k in keys:
                if k not in ops:
                    print(f"   {k[0]} {k[1]}  NOT_IN_SPEC")
                    continue
                p, params, body = ops[k]
                pp = [x.get("name") for x in params if isinstance(x, dict) and x.get("in") == "path"]
                qp = [x.get("name") + ("*" if x.get("required") else "") for x in params if isinstance(x, dict) and x.get("in") == "query"]
                rq = reqs.get(k, collections.Counter())
                top = ", ".join(f"{t}:{s}x{n}" for (t, s), n in rq.most_common(6))
                print(f"   {k[0]} {p} path={pp} query={qp[:4]} body={body} seeds={seed_ops.get(k[1], 0)} reqs={sum(rq.values())} [{top}]")


if __name__ == "__main__":
    main()
