"""Run the frozen v2 on fresh clones of the five held-out v3 labs, one lab at a time, then score strictly.

  python benchmarks/run_heldout_v3.py --out C:/falsifyREST-runs/v2-heldout-v3-frozen [--labs kavita,ghost]

Each lab: reset and seed a fresh copy (labs/v3_clone.py), log the GT actors in, run with the lab's base config
(benchmarks/heldout_v3/<lab>.yaml, written before any run), remove the copy. Ghost runs behind the Origin proxy
(labs/v3_origin_proxy.py). There is no LLM cache to reuse: these labs are new to this code.
The GT (benchmarks/gt/heldout_v3.json) was pre-registered before the first run.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
V3LAB = Path(r"C:\falsifyREST-runs\v3lab")
LABS = ("kavita", "flowise", "anythingllm", "docmost", "ghost")
GT = HERE / "gt" / "heldout_v3.json"


def sh(*cmd, cwd: Path | None = None) -> None:
    print("[run]", " ".join(str(c) for c in cmd)[:200], flush=True)
    subprocess.run([str(c) for c in cmd], cwd=cwd, check=True)


def base_url(lab: str) -> str:
    return subprocess.check_output([PY, str(HERE / "labs/v3_clone.py"), "base-url", lab], text=True).strip()


def run_lab(lab: str, out: Path) -> None:
    sh(PY, HERE / "labs/v3_clone.py", "reset", lab)
    proxy = None
    try:
        if lab == "ghost":
            proxy = subprocess.Popen([PY, str(HERE / "labs/v3_origin_proxy.py"), "--listen", "28095",
                                      "--upstream", "18095", "--origin", "http://localhost:18095"])
            time.sleep(2)
        sh(PY, HERE / "labs/v3_clone.py", "tokens", lab)
        sh(PY, HERE / "run_dev_lab.py", "--ref-config", HERE / "heldout_v3" / f"{lab}.yaml", "--out", out,
           "--base-url", base_url(lab), "--env-ps1", V3LAB / f"tokens-{lab}.ps1", "--lab", lab,
           "--actors-json", V3LAB / f"actors-{lab}.json",
           "--state-reset", f"v3_clone.py reset {lab}: compose rm -v + up + lab.py seed {lab} on asset-v3-clone")
    finally:
        if proxy is not None:
            proxy.terminate()
        sh(PY, HERE / "labs/v3_clone.py", "down", lab)


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--labs", default=",".join(LABS))
    ap.add_argument("--rep", default="rep1")
    a = ap.parse_args()
    labs = [x for x in a.labs.split(",") if x]
    sh(PY, HERE / "labs/v3_clone.py", "prepare")
    failed = []
    for lab in labs:
        try:
            run_lab(lab, a.out / lab / a.rep)
        except subprocess.CalledProcessError as exc:
            failed.append(lab)
            print(f"[fail] {lab}: {exc}", flush=True)
    runs = [f"{lab}={a.out / lab / a.rep / 'artifacts'}" for lab in labs if lab not in failed]
    if runs:
        for tier, flag in (("violated", []), ("with-suspected", ["--with-suspected"])):
            sh(PY, HERE / "score_strict.py", *runs, "--gt", GT, *flag, "--json", a.out / f"score-strict-{tier}-{a.rep}.json")
    print(json.dumps({"failed": failed}))


if __name__ == "__main__":
    main()
