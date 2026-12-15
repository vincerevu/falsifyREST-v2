"""Fresh, independent copies of the five held-out v3 labs (compose.knowledge.yaml), on host ports shifted by 10000.

The lab directory D:/asset/docker-lab is copied (scripts, compose files, .env, generated media) into the clone
directory; in the copy the compose project is renamed, every host port and public URL is shifted, and the shared
Api helper and browser Origin add the shift, so the copied seed scripts talk to the clone only. The original
asset-five project is never touched.

Actors are the seeded accounts under the role names of the held-out GT (benchmarks/gt/heldout_v3.json); the
mapping is ACTORS below and was fixed before any run. Applications whose seed creates no account for a GT role
get none (Flowise CE has a single account: owner_b does not exist; member_a is a low-privilege API key).
After the lab's own seed, v3_gt_seed.py adds the data the GT rows need (and the suspended manager / revoked
member accounts, actors suspended_mgr and revoked_member).

  python v3_clone.py prepare
  python v3_clone.py reset kavita      # down -v, up, seed: a pristine seeded lab
  python v3_clone.py tokens kavita     # writes tokens-kavita.ps1 (env vars) and actors-kavita.json
  python v3_clone.py down kavita
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.request import HTTPCookieProcessor, build_opener

SRC = Path(r"D:\asset\docker-lab")
CLONE = Path(r"C:\falsifyREST-runs\v3lab")
PROJECT = "asset-v3-clone"
OFFSET = 10000
SERVICES = {  # lab -> (services to start, services to remove, volumes, original port)
    "kavita": (["kavita"], ["kavita"], ["kavita-config"], 8091),
    "flowise": (["flowise"], ["flowise"], ["flowise-data"], 8092),
    "anythingllm": (["anythingllm"], ["anythingllm"], ["anythingllm-data"], 8093),
    "docmost": (["docmost"], ["docmost", "docmost-db", "docmost-cache"], ["docmost-data", "docmost-db"], 8094),
    "ghost": (["ghost"], ["ghost", "lab-mail"], ["ghost-content"], 8095),
}
# GT role -> (seeded account, application role). "admin" is the lab administrator account.
ACTORS = {
    "kavita": {"admin": ("admin", "Admin"), "user_a": ("member", "User"), "user_b": ("editor", "User"),
               "readonly": ("viewer", "ReadOnly")},
    "flowise": {"owner_a": ("admin", "owner"), "member_a": ("apikey-lowpriv", "member")},
    "anythingllm": {"admin": ("admin", "admin"), "manager": ("maintainer", "manager"),
                    "user_a": ("operator", "default"), "user_b": ("auditor", "default"),
                    "suspended_mgr": ("suspendedmgr", "manager")},
    "docmost": {"owner": ("admin", "owner"), "admin": ("maintainer", "admin"), "member": ("editor", "member"),
                "revoked_member": ("viewer", "member")},
    "ghost": {"owner": ("admin", "Owner"), "admin": ("maintainer", "Administrator"), "editor": ("editor", "Editor"),
              "author": ("viewer", "Author"), "contributor": ("other", "Contributor")},
}
# Ghost staff sessions need an Origin header; the harness proxy (v3_origin_proxy.py) adds it on this port.
PROXY_PORT = {"ghost": 28095}


def prepare() -> None:
    CLONE.mkdir(parents=True, exist_ok=True)
    for f in SRC.iterdir():
        if f.is_file() and (f.suffix in {".py", ".yaml", ".conf", ".js"} or f.name == ".env"):
            shutil.copy2(f, CLONE / f.name)
    shutil.copytree(SRC / "generated" / "kavita", CLONE / "generated" / "kavita", dirs_exist_ok=True)
    for compose_file in CLONE.glob("compose*.yaml"):
        text = compose_file.read_text(encoding="utf-8")
        text = text.replace("name: asset-five", f"name: {PROJECT}", 1)
        text = re.sub(r"127\.0\.0\.1:(\d+):", lambda m: f"127.0.0.1:{int(m.group(1)) + OFFSET}:", text)
        text = re.sub(r"localhost:(\d+)", lambda m: f"localhost:{int(m.group(1)) + OFFSET}", text)
        compose_file.write_text(text, encoding="utf-8")
    if f"name: {PROJECT}" not in (CLONE / "compose.yaml").read_text(encoding="utf-8"):
        raise SystemExit("compose.yaml project name not renamed; refusing to touch the original project")
    lab = (CLONE / "lab.py").read_text(encoding="utf-8")
    old = '        self.base = f"http://127.0.0.1:{port}"'
    if old not in lab:
        raise SystemExit("lab.py Api base line not found; refusing to seed against unknown ports")
    (CLONE / "lab.py").write_text(lab.replace(old, f'        self.base = f"http://127.0.0.1:{{port + {OFFSET}}}"'),
                                  encoding="utf-8")
    sup = (CLONE / "seed_support.py").read_text(encoding="utf-8")
    old = 'api.headers["Origin"] = f"http://localhost:{port}"'
    if old not in sup:
        raise SystemExit("seed_support.py Origin line not found")
    (CLONE / "seed_support.py").write_text(
        sup.replace(old, f'api.headers["Origin"] = f"http://localhost:{{port + {OFFSET}}}"'), encoding="utf-8")
    print(f"prepared {CLONE}")


def _compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", "--env-file", ".env", "-f", "compose.yaml", *args],
                          cwd=CLONE, check=check, capture_output=True, text=True)


def down(lab: str) -> None:
    _, remove, volumes, _ = SERVICES[lab]
    _compose("rm", "-s", "-f", "-v", *remove, check=False)
    for vol in volumes:
        subprocess.run(["docker", "volume", "rm", "-f", f"{PROJECT}_{vol}"], capture_output=True, check=False)


def reset(lab: str) -> None:
    down(lab)
    services, _, _, _ = SERVICES[lab]
    _compose("up", "-d", *services)
    for attempt in range(1, 4):
        res = subprocess.run([sys.executable, "lab.py", "seed", lab], cwd=CLONE, capture_output=True, text=True)
        print(res.stdout[-1500:], flush=True)
        if res.returncode == 0:
            print(f"{lab}: reset and seeded")
            break
        print(f"{lab}: seed attempt {attempt} failed: {res.stderr[-800:]}", flush=True)
        time.sleep(15)
    else:
        raise SystemExit(f"{lab}: seeding failed")
    gt_seed = Path(__file__).with_name("v3_gt_seed.py")
    res = subprocess.run([sys.executable, str(gt_seed), lab, "--lab-dir", str(CLONE)], cwd=CLONE,
                         capture_output=True, text=True)
    print(res.stdout[-3000:], flush=True)
    if res.returncode != 0:
        raise SystemExit(f"{lab}: GT preconditions incomplete: {res.stderr[-1500:]}")


def _session(port: int):
    """An Api on the clone with its own cookie jar and the clone's Origin (as a browser would send)."""
    from lab import Api
    jar = CookieJar()
    api = Api(port)
    api.headers["Origin"] = f"http://localhost:{port + OFFSET}"
    api.open = build_opener(HTTPCookieProcessor(jar)).open
    return api, jar


def _cookie(jar: CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    raise RuntimeError(f"no {name} cookie after login")


def _credentials(account: str, s: dict) -> tuple[str, str]:
    from lab import account as lab_account
    if account == "admin":
        return s["LAB_ADMIN_EMAIL"], s["LAB_ADMIN_PASSWORD"]
    return lab_account(account, s)


def _login(lab: str, account: str, s: dict) -> tuple[dict, str]:
    """Return (auth block without env, secret) for one seeded account."""
    from lab import Api
    port = SERVICES[lab][3]
    if lab == "anythingllm" and account == "suspendedmgr":  # suspended: only its browser-extension key works
        extra = json.loads((CLONE / "gt-extra-anythingllm.json").read_text(encoding="utf-8"))
        return {"type": "bearer"}, extra["suspended_mgr_brx_key"]
    email, pw = _credentials(account, s)
    if lab == "kavita":
        user = "studio-admin" if account == "admin" else account
        return {"type": "bearer"}, Api(port).post("/api/Account/login", {"username": user, "password": pw})["token"]
    if lab == "anythingllm":
        user = "studio-admin" if account == "admin" else account
        return {"type": "bearer"}, Api(port).post("/api/request-token", {"username": user, "password": pw})["token"]
    if lab == "docmost":
        api, jar = _session(port)
        api.post("/api/auth/login", {"email": email, "password": pw})
        return {"type": "cookie", "cookie": "authToken"}, _cookie(jar, "authToken")
    if lab == "ghost":
        sys.path.insert(0, str(CLONE))
        from seed_ghost import login as ghost_login  # handles the e-mailed device verification code
        api, jar = _session(port)
        api.headers["Accept-Version"] = "v6.0"
        ghost_login(api, email, pw)
        return {"type": "cookie", "cookie": "ghost-admin-api-session"}, _cookie(jar, "ghost-admin-api-session")
    raise ValueError(lab)


def _flowise_keys(s: dict) -> dict[str, str]:
    """Flowise CE has one account: owner_a is an API key with every permission the CE offers keys, member_a a key
    granted only chatflow viewing (CE enforces per-key permissions; an empty list is refused)."""
    api, _ = _session(8092)
    api.headers["x-request-from"] = "internal"
    api.post("/api/v1/auth/login", {"email": s["LAB_ADMIN_EMAIL"], "password": s["LAB_ADMIN_PASSWORD"]})
    offered = json.dumps(api.get("/api/v1/auth/permissions/API_KEY"))
    every = sorted(set(re.findall(r'"([a-zA-Z]+:[a-zA-Z-]+)"', offered)) - {"x-request-from:internal"})
    every = [p for p in every if not p.startswith(("workspace:", "admin:"))]
    out = {}
    for name, perms in (("owner_a", every), ("member_a", ["chatflows:view"])):
        created = api.post("/api/v1/apikey", {"keyName": f"gt-{name}", "permissions": perms})
        rows = created if isinstance(created, list) else [created]  # the service returns every key of the workspace
        row = [r for r in rows if r.get("keyName") == f"gt-{name}"][-1]
        if sorted(row.get("permissions") or []) != sorted(perms):
            raise RuntimeError(f"Flowise stored other permissions for the {name} key: {row.get('permissions')!r}")
        out[name] = row["apiKey"]
    return out


def _login_retrying(lab: str, account: str, s: dict) -> tuple[dict, str]:
    """Log in, waiting out login throttling (429, honouring Retry-After)."""
    for attempt in range(1, 11):
        try:
            return _login(lab, account, s)
        except Exception as exc:
            if getattr(exc, "status", None) != 429 or attempt == 10:
                raise
            time.sleep(float(getattr(exc, "retry_after", None) or 15))
    raise RuntimeError("unreachable")


def tokens(lab: str) -> None:
    sys.path.insert(0, str(CLONE))
    from lab import read_settings  # the clone's copy: ports already shifted
    s = read_settings()
    env, actors = {}, [{"name": "anonymous"}]
    flowise = _flowise_keys(s) if lab == "flowise" else {}
    for gt_name, (account, role) in ACTORS[lab].items():
        if lab == "flowise":
            auth, secret = {"type": "bearer"}, flowise[gt_name]
        else:
            auth, secret = _login_retrying(lab, account, s)
        var = f"FALSIFYREST_V3_{lab.upper()}_{gt_name.upper()}_TOKEN"
        env[var] = secret
        actors.append({"name": gt_name, "role": role, "auth": {**auth, "env": var}})
    (CLONE / f"tokens-{lab}.ps1").write_text("".join(f"$env:{k} = '{v}'\n" for k, v in env.items()), encoding="utf-8")
    (CLONE / f"actors-{lab}.json").write_text(json.dumps(actors, indent=1), encoding="utf-8")
    print(f"{lab}: {len(env)} tokens written")


def base_url(lab: str) -> str:
    return f"http://127.0.0.1:{PROXY_PORT.get(lab, SERVICES[lab][3] + OFFSET)}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["prepare", "reset", "tokens", "down", "base-url"])
    ap.add_argument("lab", nargs="?", choices=list(SERVICES))
    a = ap.parse_args()
    if a.action == "prepare":
        prepare()
    elif a.action == "base-url":
        print(base_url(a.lab))
    else:
        {"reset": reset, "tokens": tokens, "down": down}[a.action](a.lab)


if __name__ == "__main__":
    main()
