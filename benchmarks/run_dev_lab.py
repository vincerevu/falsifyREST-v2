"""Run one v2 scan on a (cloned) dev lab from a reference run's config, recording how the lab state was reset.

  python benchmarks/run_dev_lab.py --ref-config <old run>/config.yaml --out <run dir> \
      --base-url http://127.0.0.1:4260 --env-ps1 <load-env.ps1> --llm-cache-from <old run>/llm-cache \
      --state-reset "lab-state restore of C:/.../gt-kimai-250 into clone-kimai"

The reference config is copied except for base_url, output_dir, llm.cache_dir and state_reset. Sections the
scanner now fixes in code (budget, grid, global_oracles, priors, llm.max_calls) and keys it never read are dropped
and listed in dropped-config-keys.json, so every lab runs the one fixed method.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
LLM_KEY_YAML = Path(r"D:\Research\falsifyREST\configs\action-20261207-kimai-A.local.yaml")


def _ps1_env(path: Path) -> dict[str, str]:
    cmd = ["pwsh", "-NoProfile", "-Command",
           f". '{path}'; Get-ChildItem Env:FALSIFYREST_* | ForEach-Object {{ @{{k=$_.Name; v=$_.Value}} }} "
           "| ConvertTo-Json -Compress"]
    items = json.loads(subprocess.check_output(cmd, text=True))
    items = [items] if isinstance(items, dict) else items
    return {i["k"]: i["v"] for i in items}


def _drop_unknown(cfg: dict) -> list[str]:
    sys.path.insert(0, str(REPO / "src"))
    from falsifyrest import config as c

    dropped = [f"{k}={cfg[k]!r}" for k in list(cfg) if k not in c._TOP_KEYS]
    for k in [k for k in list(cfg) if k not in c._TOP_KEYS]:
        del cfg[k]
    for section, allowed in c._SECTION_KEYS.items():
        sec = cfg.get(section)
        if isinstance(sec, dict):
            for k in [k for k in sec if k not in allowed]:
                dropped.append(f"{section}.{k}={sec.pop(k)!r}")
    return dropped


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref-config", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--env-ps1", type=Path, action="append", default=[])
    ap.add_argument("--llm-cache-from", type=Path)
    ap.add_argument("--state-reset", required=True)
    ap.add_argument("--actors-json", type=Path, help="replace the config's actors (e.g. a clone's fresh tokens)")
    ap.add_argument("--lab", help="lab name: sets target.spec_authoritative from benchmarks/spec_provenance.json")
    a = ap.parse_args()

    out = a.out
    (out / "artifacts").mkdir(parents=True, exist_ok=True)
    cache = out / "llm-cache"
    if a.llm_cache_from and a.llm_cache_from.exists():
        shutil.copytree(a.llm_cache_from, cache, dirs_exist_ok=True)
    cache.mkdir(exist_ok=True)

    cfg = yaml.safe_load(a.ref_config.read_text(encoding="utf-8"))
    cfg["target"]["base_url"] = a.base_url
    if a.lab:
        prov = json.loads((Path(__file__).resolve().parent / "spec_provenance.json").read_text(encoding="utf-8"))
        cfg["target"]["spec_authoritative"] = bool(prov[a.lab]["authoritative"])
    cfg["output_dir"] = (out / "artifacts").as_posix()
    cfg.setdefault("llm", {})["cache_dir"] = cache.as_posix()
    if a.actors_json:
        cfg["actors"] = json.loads(a.actors_json.read_text(encoding="utf-8"))
    dropped = _drop_unknown(cfg)
    (out / "dropped-config-keys.json").write_text(json.dumps(dropped, indent=1), encoding="utf-8")
    cfg["state_reset"] = {"method": a.state_reset, "at": datetime.now(UTC).isoformat(timespec="seconds")}
    cfg_path = out / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    env = os.environ.copy()
    for ps1 in a.env_ps1:
        env.update(_ps1_env(ps1))
    if LLM_KEY_YAML.exists():
        key = (yaml.safe_load(LLM_KEY_YAML.read_text(encoding="utf-8")).get("llm") or {}).get("api_key")
        if key:
            env["FALSIFYREST_LLM_API_KEY"] = str(key)
    env["PYTHONPATH"] = str(REPO / "src")
    commit = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(REPO), "status", "--porcelain", "--", "src"], text=True).strip()
    if dirty:
        commit += "-dirty"
        diff = subprocess.check_output(["git", "-C", str(REPO), "diff", "HEAD", "--", "src"], text=True)
        (out / "code-diff.patch").write_text(diff, encoding="utf-8")
    (out / "code-commit.txt").write_text(commit, encoding="utf-8")

    t0 = time.time()
    with (out / "scan-console.log").open("w", encoding="utf-8") as log:
        proc = subprocess.run(
            [sys.executable, "-c",
             "import sys; from pathlib import Path; from falsifyrest.config import load_config; "
             "from falsifyrest.pipeline import run_scan; run_scan(load_config(Path(sys.argv[1])))",
             str(cfg_path)],
            env=env, stdout=log, stderr=subprocess.STDOUT, check=False)
    (out / "scan-exit-code.txt").write_text(str(proc.returncode), encoding="utf-8")
    m = json.loads((out / "artifacts" / "manifest.json").read_text(encoding="utf-8")) if proc.returncode == 0 else {}
    print(json.dumps({"exit": proc.returncode, "seconds": round(time.time() - t0), "commit": commit,
                      "seeds": m.get("seed_count"), "cases": m.get("case_count"), "findings": m.get("finding_count"),
                      "requests": (m.get("budget") or {}).get("used"), "llm_calls": m.get("llm_calls"),
                      "llm_cache_hits": m.get("llm_cache_hits")}))


if __name__ == "__main__":
    main()
