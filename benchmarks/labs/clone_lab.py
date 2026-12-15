"""Clone a stopped Docker Compose lab into an independent copy on other host ports.

The original containers and volumes are only read: each volume is copied (read-only mount) into a new volume,
and new containers are started from the original images with the original environment, command and mounts on a
private network that keeps the service names as aliases. Environment values that mention an original host port
are rewritten to the clone's port. Use it to run an experiment while another job may be using the original lab.

  python clone_lab.py up   --project falsifyrest-gt-kimai-250 --clone clone-kimai --port-offset 1000
  python clone_lab.py down --clone clone-kimai          # removes the clone containers, network and volumes
  python clone_lab.py up   --project <running project> --clone clone-memos --fresh-volumes
      # reads only container metadata (image, env, mounts) and starts the clone on new, empty volumes; the
      # caller restores the clone's data from a snapshot. The original's volumes are never opened.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import time

LABEL_PROJECT = "com.docker.compose.project"
LABEL_SERVICE = "com.docker.compose.service"
CLONE_LABEL = "falsifyrest.clone"


def _docker(*args: str, check: bool = True) -> str:
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:3])} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _project_containers(project: str) -> list[dict]:
    ids = _docker("ps", "-a", "-q", "--filter", f"label={LABEL_PROJECT}={project}").split()
    if not ids:
        raise SystemExit(f"no containers for compose project {project}")
    return json.loads(_docker("inspect", *ids))


def _running(project: str) -> list[str]:
    return _docker("ps", "-q", "--filter", f"label={LABEL_PROJECT}={project}").split()


def _copy_volume(src: str, dst: str) -> None:
    _docker("volume", "create", "--label", f"{CLONE_LABEL}=1", dst)
    _docker("run", "--rm", "-v", f"{src}:/from:ro", "-v", f"{dst}:/to", "alpine:3",
            "sh", "-c", "cp -a /from/. /to/")


def up(project: str, clone: str, port_offset: int, allow_running: bool, fresh_volumes: bool = False,
       fresh_if_running: bool = False, overlay_dir: str | None = None) -> dict:
    # A stopped original is copied whole (application state outside the database, e.g. signing keys, comes
    # along); a running one is never opened and the clone starts on empty volumes for a snapshot restore.
    fresh_volumes = fresh_volumes or (fresh_if_running and _running(project))
    if _running(project) and not (allow_running or fresh_volumes):
        raise SystemExit(f"{project} has running containers; refusing to copy live volumes")
    containers = _project_containers(project)
    network = f"{clone}-net"
    _docker("network", "create", "--label", f"{CLONE_LABEL}=1", network)
    port_map: dict[str, str] = {}
    for c in containers:
        for binds in (c["HostConfig"].get("PortBindings") or {}).values():
            for b in binds or []:
                port_map[b["HostPort"]] = str(int(b["HostPort"]) + port_offset)
    # Services without published ports (databases, caches) start first.
    containers.sort(key=lambda c: bool(c["HostConfig"].get("PortBindings")))
    started = []
    overlays: list[tuple[str, str, str]] = []  # (overlay dir, clone container, mount destination)
    for c in containers:
        service = c["Config"]["Labels"][LABEL_SERVICE]
        name = f"{clone}-{service}"
        args = ["run", "-d", "--name", name, "--network", network, "--network-alias", service,
                "--label", f"{CLONE_LABEL}={clone}"]
        for m in c["Mounts"]:
            if m["Type"] == "volume":
                dst = f"{clone}_{m['Name']}"
                if fresh_volumes:
                    _docker("volume", "create", "--label", f"{CLONE_LABEL}=1", dst)
                    # Files kept outside the database (e.g. signing keys) a fresh volume lacks: a prepared copy.
                    ovl = os.path.join(overlay_dir, m["Name"]) if overlay_dir else None
                    if ovl and os.path.isdir(ovl):
                        overlays.append((ovl, name, m["Destination"]))
                else:
                    _copy_volume(m["Name"], dst)
                args += ["-v", f"{dst}:{m['Destination']}"]
            elif m["Type"] == "bind":
                args += ["-v", f"{m['Source']}:{m['Destination']}{'' if m['RW'] else ':ro'}"]
        for cport, binds in (c["HostConfig"].get("PortBindings") or {}).items():
            for b in binds or []:
                args += ["-p", f"{b.get('HostIp') or '127.0.0.1'}:{port_map[b['HostPort']]}:{cport}"]
        for env in c["Config"].get("Env") or []:
            for old, new in port_map.items():
                env = env.replace(f":{old}", f":{new}")
            args += ["-e", env]
        if c["Config"].get("Entrypoint"):
            args += ["--entrypoint", c["Config"]["Entrypoint"][0]]
        args.append(c["Config"]["Image"])
        if c["Config"].get("Entrypoint"):
            args += c["Config"]["Entrypoint"][1:]
        args += c["Config"].get("Cmd") or []
        _docker(*args)
        for ovl, cname, dest in [o for o in overlays if o[1] == name]:
            # Copied files keep the owner the image gave that entry (the service's user) and owner-only access,
            # as key files require.
            owners = {e: _docker("exec", cname, "sh", "-c", f"stat -c %u:%g '{dest}/{e}' 2>/dev/null || "
                                 f"stat -c %u:%g '{dest}'").strip() for e in os.listdir(ovl)}
            _docker("cp", f"{ovl}{os.sep}.", f"{cname}:{dest}")
            for e, owner in owners.items():
                _docker("exec", "-u", "0", cname, "sh", "-c",
                        f"chown -R {owner} '{dest}/{e}' && find '{dest}/{e}' -type f -exec chmod 600 {{}} +")
        started.append({"service": service, "original": c["Name"].lstrip("/"), "clone": name})
        time.sleep(8 if not c["HostConfig"].get("PortBindings") else 1)
    return {"clone": clone, "network": network, "ports": port_map, "containers": started}


def down(clone: str) -> None:
    for cid in _docker("ps", "-a", "-q", "--filter", f"label={CLONE_LABEL}={clone}").split():
        _docker("rm", "-f", cid)
    _docker("network", "rm", f"{clone}-net", check=False)
    for vol in _docker("volume", "ls", "-q", "--filter", f"name=^{clone}_").split():
        _docker("volume", "rm", vol)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["up", "down"])
    ap.add_argument("--project")
    ap.add_argument("--clone", required=True)
    ap.add_argument("--port-offset", type=int, default=1000)
    ap.add_argument("--allow-running", action="store_true")
    ap.add_argument("--fresh-volumes", action="store_true",
                    help="new empty volumes instead of copies (safe while the original runs; restore a snapshot)")
    ap.add_argument("--overlay-dir", help="per-volume folders copied into fresh volumes (<dir>/<volume name>/...)")
    ap.add_argument("--fresh-volumes-if-running", action="store_true",
                    help="copy the volumes of a stopped original; use --fresh-volumes only while it runs")
    a = ap.parse_args()
    if a.action == "up":
        print(json.dumps(up(a.project, a.clone, a.port_offset, a.allow_running, a.fresh_volumes,
                            a.fresh_volumes_if_running, a.overlay_dir), indent=2))
    else:
        down(a.clone)


if __name__ == "__main__":
    main()
