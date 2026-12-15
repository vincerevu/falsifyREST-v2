"""Run v2 on cloned copies of the nine development labs, one lab at a time, then score strictly.

  python benchmarks/run_dev9.py --out C:/falsifyREST-runs/v2-clean-dev9-r2 [--labs kimai,mealie] [--rep rep1]

Old labs: clone the stopped compose project, restore the lab snapshot into the clone, run, remove the clone.
Q4 labs: reset and seed a fresh copy (q4_clone.py), log in, run, remove. Each run reuses the reference run's LLM
cache and config (never-read keys dropped), so differences come from the code.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
V1 = Path(r"D:\Research\falsifyREST")
REF_DEV = Path(r"C:\falsifyREST-runs\v2-4labs-reg-c474462-luna-20261213\rep1")
REF_Q4 = Path(r"C:\falsifyREST-runs\FINAL-189-BENCHMARK-20261213\falsifyrest-v2")
Q4LAB = Path(r"C:\falsifyREST-runs\v2-clean-dev9\q4lab")
LABSTATE = Path(r"C:\falsifyREST-runs\v2-clean-dev9\labstate")
SNAP = Path(r"C:\falsifyREST-runs\lab-snapshots")
OLD = {  # lab -> (compose project, clone port, snapshot dir, env ps1)
    "memos": ("falsifyrest-memos-20261118", 4101, "memos", LABSTATE / "memos/auth/load-env.ps1"),
    "lunary": ("falsifyrest-lunary-20261118", 4104, "lunary", Path(r"C:\falsifyREST-runs\lab-inputs\lunary-paper\load-env.ps1")),
    "kimai": ("falsifyrest-gt-kimai-250", 4260, "gt-kimai-250", Path(r"C:\falsifyREST-runs\lab-inputs\gt-kimai-250\load-env.ps1")),
    "snipeit": ("falsifyrest-snipe-it-503", 4103, "gt-snipeit-503", Path(r"C:\falsifyREST-runs\lab-inputs\snipe-it-503\load-env.ps1")),
}
Q4 = {"openwebui": 13000, "nocodb": 18082, "mealie": 19925, "vikunja": 13456, "immich": 12283}


def sh(*cmd: str, cwd: Path | None = None) -> None:
    print("[run]", " ".join(str(c) for c in cmd)[:200], flush=True)
    subprocess.run([str(c) for c in cmd], cwd=cwd, check=True)




# Files a fresh clone volume lacks (state kept outside the database), copied read-only from the original once.
OVERLAYS = Path(r"C:\falsifyREST-runs\lab-overlays")


def run_old(lab: str, out: Path) -> None:
    project, port, snap, env = OLD[lab]
    clone = f"clone-{lab}"
    sh(PY, HERE / "labs/clone_lab.py", "down", "--clone", clone)
    # A running original (another job uses it) is never read: the clone gets empty volumes + snapshot restore.
    # A stopped one is copied whole, so state kept outside the database (signing keys, uploads) comes along.
    sh(PY, HERE / "labs/clone_lab.py", "up", "--project", project, "--clone", clone, "--port-offset", "1000",
       "--fresh-volumes-if-running", "--overlay-dir", OVERLAYS / lab)
    try:
        sh("pwsh", "-NoProfile", "-File", V1 / "scripts/lab-state.ps1", "-State", LABSTATE / lab / "lab-state.json",
           "-Action", "restore", "-Dir", SNAP / snap, cwd=V1)
        sh(PY, HERE / "run_dev_lab.py", "--ref-config", REF_DEV / lab / "config.yaml", "--out", out,
           "--base-url", f"http://127.0.0.1:{port}", "--env-ps1", env, "--lab", lab, "--llm-cache-from", REF_DEV / lab / "llm-cache",
           "--state-reset", f"lab-state.ps1 restore of {SNAP / snap} into {clone} (fresh clone)")
    finally:
        sh(PY, HERE / "labs/clone_lab.py", "down", "--clone", clone)


def run_q4(lab: str, out: Path) -> None:
    sh(PY, HERE / "labs/q4_clone.py", "reset", lab)
    try:
        sh(PY, HERE / "labs/q4_clone.py", "tokens", lab)
        ref = REF_Q4 / lab / "rep2"
        sh(PY, HERE / "run_dev_lab.py", "--ref-config", ref / "config.yaml", "--out", out,
           "--base-url", f"http://127.0.0.1:{Q4[lab]}", "--env-ps1", Q4LAB / f"tokens-{lab}.ps1", "--lab", lab,
           "--actors-json", Q4LAB / f"actors-{lab}.json", "--llm-cache-from", ref / "llm-cache",
           "--state-reset", f"q4_clone.py reset {lab}: compose rm -v + up + seed_q4_2024.py on asset-q4-clone")
    finally:
        sh(PY, HERE / "labs/q4_clone.py", "down", lab)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--labs", default=",".join([*OLD, *Q4]))
    ap.add_argument("--rep", default="rep1")
    a = ap.parse_args()
    labs = [x for x in a.labs.split(",") if x]
    failed = []
    for lab in labs:
        out = a.out / lab / a.rep
        try:
            (run_old if lab in OLD else run_q4)(lab, out)
        except subprocess.CalledProcessError as exc:
            failed.append(lab)
            print(f"[fail] {lab}: {exc}", flush=True)
    runs = [f"{lab}={a.out / lab / a.rep / 'artifacts'}" for lab in labs if lab not in failed]
    sh(PY, HERE / "score_strict.py", *runs, "--json", a.out / f"score-strict-{a.rep}.json")
    print(json.dumps({"failed": failed}))


if __name__ == "__main__":
    main()
