"""Fresh, independent copies of the five Q4/2024 labs, one service at a time, on host ports shifted by 10000.

The lab directory D:/asset/docker-lab is copied (scripts, compose file, .env) into the clone directory; in the copy
the compose project is renamed, every host port is shifted, the Immich machine-learning service is never started,
and the shared Api helper adds the shift, so the copied seed scripts talk to the clone only. The original
asset-q4-2024 project is never touched.

  python q4_clone.py prepare
  python q4_clone.py reset mealie      # down -v, up, seed: a pristine seeded lab
  python q4_clone.py tokens mealie     # writes tokens-mealie.ps1 (env vars) and actors-mealie.json
  python q4_clone.py down mealie
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

SRC = Path(r"D:\asset\docker-lab")
CLONE = Path(r"C:\falsifyREST-runs\v2-clean-dev9\q4lab")
PROJECT = "asset-q4-clone"
OFFSET = 10000
SERVICES = {  # lab name -> (compose services, seed service name, original port)
    "openwebui": (["open-webui"], "open-webui", 3000),
    "nocodb": (["nocodb"], "nocodb", 8082),
    "mealie": (["mealie", "seed-notifications"], "mealie", 9925),
    "vikunja": (["vikunja", "vikunja-storage", "seed-notifications"], "vikunja", 3456),
    "immich": (["immich-server", "immich-db", "immich-redis"], "immich-server", 2283),
}
VOLUMES = {"openwebui": ["webui-data"], "nocodb": ["noco-data"], "mealie": ["mealie-data"],
           "vikunja": ["vikunja-db", "vikunja-files"], "immich": ["immich-media", "immich-db"]}


def prepare() -> None:
    CLONE.mkdir(parents=True, exist_ok=True)
    for f in SRC.iterdir():
        if f.is_file() and (f.suffix in {".py", ".yaml", ".conf", ".js"} or f.name == ".env"):
            shutil.copy2(f, CLONE / f.name)
    compose = (CLONE / "compose.q4-2024.yaml").read_text(encoding="utf-8")
    compose = compose.replace("name: asset-q4-2024", f"name: {PROJECT}", 1)
    compose = re.sub(r"127\.0\.0\.1:(\d+):", lambda m: f"127.0.0.1:{int(m.group(1)) + OFFSET}:", compose)
    compose = re.sub(r"localhost:(\d+)", lambda m: f"localhost:{int(m.group(1)) + OFFSET}", compose)
    (CLONE / "compose.q4-2024.yaml").write_text(compose, encoding="utf-8")
    lab = (CLONE / "lab.py").read_text(encoding="utf-8")
    old = '        self.base = f"http://127.0.0.1:{port}"'
    if old not in lab:
        raise SystemExit("lab.py Api base line not found; refusing to seed against unknown ports")
    lab = lab.replace(old, f'        self.base = f"http://127.0.0.1:{{port + {OFFSET}}}"  # q4 clone shift')
    (CLONE / "lab.py").write_text(lab, encoding="utf-8")
    # lab.compose() drives the main lab project (compose.yaml); without the file any such call fails in the copy.
    (CLONE / "compose.yaml").unlink(missing_ok=True)
    print(f"prepared {CLONE}")


def _compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", "--env-file", ".env", "-f", "compose.q4-2024.yaml", *args],
                          cwd=CLONE, check=check, capture_output=True, text=True)


def down(lab: str) -> None:
    services, _, _ = SERVICES[lab]
    _compose("rm", "-s", "-f", "-v", *services, check=False)
    for vol in VOLUMES[lab]:
        subprocess.run(["docker", "volume", "rm", "-f", f"{PROJECT}_{vol}"], capture_output=True, check=False)


def reset(lab: str) -> None:
    down(lab)
    services, seed_name, _ = SERVICES[lab]
    _compose("up", "-d", services[0])  # its own dependencies only (never immich-machine-learning)
    time.sleep(45)
    for attempt in range(1, 4):
        res = subprocess.run([sys.executable, "seed_q4_2024.py", seed_name], cwd=CLONE, capture_output=True, text=True)
        if res.returncode == 0:
            print(f"{lab}: reset and seeded")
            return
        print(f"{lab}: seed attempt {attempt} failed: {res.stderr[-400:]}", flush=True)
        time.sleep(15)
    raise SystemExit(f"{lab}: seeding failed")


# Actor roles and tenants as the seed scripts create them (the same kind of setup the older dev-lab configs
# declare). Roles are the account's studio role; a tenant is set only where the application has tenants
# (Mealie groups: "other" is seeded into the second group "Workshop Kitchens").
ROLES = {
    "openwebui": {"admin": "ADMIN", "editor": "USER", "viewer": "USER", "other": "USER", "auditor": "USER"},
    "nocodb": {"admin": "SUPER_ADMIN", "maintainer": "CREATOR", "editor": "EDITOR", "importer": "COMMENTER",
               "viewer": "VIEWER"},
    "mealie": {"admin": "ADMIN", "editor": "ORGANIZER", "viewer": "VIEWER", "member": "ORGANIZER", "other": "MANAGER"},
    "vikunja": {"admin": "OWNER", "editor": "WRITER", "viewer": "READER", "operator": "WRITER", "other": "OWNER"},
    "immich": {"admin": "ADMIN", "editor": "OWNER", "operator": "ALBUM_EDITOR", "viewer": "ALBUM_VIEWER",
               "other": "USER"},
}
TENANTS = {"mealie": {"admin": "home", "editor": "home", "viewer": "home", "member": "home", "other": "workshop"}}


def tokens(lab: str) -> None:
    sys.path.insert(0, str(CLONE))
    from lab import Api, account, read_settings  # the clone's copy: ports already shifted
    s = read_settings()
    admin = ("admin", s["LAB_ADMIN_EMAIL"], s["LAB_ADMIN_PASSWORD"])
    port = SERVICES[lab][2]
    prefix = {"openwebui": "OW", "nocodb": "NC", "mealie": "ML", "vikunja": "VK", "immich": "IM"}[lab]
    others = {"openwebui": ("editor", "viewer", "other", "auditor"), "nocodb": ("maintainer", "editor", "importer", "viewer"),
              "mealie": ("editor", "viewer", "member", "other"), "vikunja": ("editor", "viewer", "operator", "other"),
              "immich": ("editor", "operator", "viewer", "other")}[lab]
    people = [admin] + [(n, *account(n, s)) for n in others]
    env, actors = {}, [{"name": "anonymous"}]
    for name, email, pw in people:
        tok = _with_rate_limit_retry(_login, lab, Api(port), name, email, pw)
        var = f"FALSIFYREST_Q4_{prefix}_{name.upper()}_TOKEN"
        env[var] = tok
        auth = ({"type": "header", "header": "xc-auth", "prefix": "", "env": var} if lab == "nocodb"
                else {"type": "bearer", "env": var})
        actor = {"name": name, "role": ROLES[lab][name], "auth": auth}
        if name in TENANTS.get(lab, {}):
            actor["tenant"] = TENANTS[lab][name]
        actors.append(actor)
    (CLONE / f"tokens-{lab}.ps1").write_text("".join(f"$env:{k} = '{v}'\n" for k, v in env.items()), encoding="utf-8")
    (CLONE / f"actors-{lab}.json").write_text(json.dumps(actors, indent=1), encoding="utf-8")
    print(f"{lab}: {len(env)} tokens written")


def _with_rate_limit_retry(call, *args, attempts: int = 8):
    for attempt in range(1, attempts + 1):
        try:
            return call(*args)
        except Exception as exc:  # lab.ApiError carries the status in its message
            if "429" not in str(exc) or attempt == attempts:
                raise
            time.sleep(15)
    return None


def _login(lab: str, api, name: str, email: str, pw: str) -> str:
    if lab == "openwebui":
        return api.post("/api/v1/auths/signin", {"email": email, "password": pw})["token"]
    if lab == "nocodb":
        return api.post("/api/v2/auth/user/signin", {"email": email, "password": pw})["token"]
    if lab == "mealie":
        body = urllib.parse.urlencode({"username": email, "password": pw}).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        return api.post("/api/auth/token", body, headers=headers)["access_token"]
    if lab == "vikunja":
        uname = "studio-admin" if name == "admin" else name
        return api.post("/api/v1/login", {"username": uname, "password": pw})["token"]
    return api.post("/api/auth/login", {"email": email, "password": pw})["accessToken"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["prepare", "reset", "tokens", "down"])
    ap.add_argument("lab", nargs="?", choices=list(SERVICES))
    a = ap.parse_args()
    if a.action == "prepare":
        prepare()
    else:
        {"reset": reset, "tokens": tokens, "down": down}[a.action](a.lab)


if __name__ == "__main__":
    main()
