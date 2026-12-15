"""Add the data the held-out v3 GT rows need, on top of the lab's own seed (lab.py seed <app>); never edits it.

Each step names the GT rows it serves and prints OK, SKIP (already there) or FAILED; the run exits 1 if any step
failed, so a missing precondition is never silent. Values the scanner needs (keys of accounts created here) are
written to <lab-dir>/gt-extra-<lab>.json. Steps that the free edition cannot support are listed as NOT POSSIBLE
with the reason (read from the application's source at the pinned tag).

  python v3_gt_seed.py kavita --lab-dir C:/falsifyREST-runs/v3lab      # a clone (ports shifted by its lab.py)
  python v3_gt_seed.py ghost  --lab-dir D:/asset/docker-lab            # or the original lab

Not possible on the pinned free editions:
  Flowise 3.1.1 CE  datasets / dataset rows / evaluators / evaluations: routes gated by checkFeatureByPlan, 403
                    without a licence (FL-02..FL-05 targets); a second user or workspace (owner_b): one organisation
                    only, invites and workspaces are licence features (FL-02..FL-10 attacker).
                    upsert history (FL-12) needs a vector-store upsert with a working embedding model.
  Docmost 0.90.0    page-level access restrictions (DM-04): the endpoints live in the enterprise submodule.
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
import traceback
from pathlib import Path

RESULTS: list[tuple[str, str, str]] = []


def step(rows: str, what: str):
    def wrap(fn):
        def run(*args, **kwargs):
            try:
                note = fn(*args, **kwargs)
                RESULTS.append((rows, what, note or "OK"))
                return note
            except Exception as exc:  # report and continue with the other steps
                RESULTS.append((rows, what, f"FAILED: {exc}"))
                traceback.print_exc()
                return None
        return run
    return wrap


def rate_limited(call, *args, attempts: int = 10):
    """Retry a call the server answered 429 (login throttling), honouring Retry-After."""
    for attempt in range(1, attempts + 1):
        try:
            return call(*args)
        except Exception as exc:
            if getattr(exc, "status", None) != 429 or attempt == attempts:
                raise
            time.sleep(float(getattr(exc, "retry_after", None) or 15))
    return None


def rows_of(result):
    if isinstance(result, dict):
        return result.get("items", result.get("data", result.get("users", [])))
    return result


# ---------------------------------------------------------------- Kavita
def kavita(lab_dir: Path, s: dict, extra: dict) -> None:
    from lab import Api, account

    def login(name: str) -> Api:
        api = Api(8091)
        user, pw = ("studio-admin", s["LAB_ADMIN_PASSWORD"]) if name == "admin" else (name, account(name, s)[1])
        api.token = api.post("/api/Account/login", {"username": user, "password": pw})["token"]
        return api

    admin = login("admin")

    lib_id = {row["name"]: row["id"] for row in admin.get("/api/Library/libraries")}
    # GT: user_b holds only the public library; user_a reads it and two restricted ones (one EPUB for
    # annotations, one CBZ for page bookmarks); readonly keeps its own pair.
    libraries = {"member": ["Studio Field Guides", "Studio Reference", "Studio Illustrated Journals"],
                 "editor": ["Studio Field Guides"]}

    @step("KV-01 KV-07 KV-08 KV-09", "GT readers: library split (user_b public only) and no age restriction")
    def readers():
        # The lab seed invites readers with ageRating 0 ("Unknown" only), which hides every rated (CBZ) series.
        for user in admin.get("/api/Users", query={"includePending": "false"}):
            if user["username"] not in ("member", "editor", "viewer"):
                continue
            current = sorted(lib["id"] for lib in user.get("libraries") or [])
            wanted = sorted(lib_id[n] for n in libraries.get(user["username"], [])) or current
            if (user.get("ageRestriction") or {}).get("ageRating") == -1 and current == wanted:
                continue
            admin.post("/api/Account/update", {
                "userId": user["id"], "username": user["username"], "email": user["email"],
                "roles": user["roles"], "libraries": wanted,
                "ageRestriction": {"ageRating": -1, "includeUnknowns": True}})
        return None

    readers()
    ua, ub = login("member"), login("editor")  # user_a, user_b (v3_clone.ACTORS)
    libs_b = {row["id"] for row in ub.get("/api/Library/libraries")}
    restricted = [row for row in ua.get("/api/Library/libraries") if row["id"] not in libs_b]
    if not restricted:
        raise SystemExit("Kavita: user_a has no library that user_b lacks")
    series = ua.post("/api/Series/all-v2", {"statements": [], "combination": 0}, query={"pageNumber": 1, "pageSize": 100})

    def first_chapter(lib_name: str):
        lib = next(row for row in restricted if row["name"] == lib_name)
        in_lib = [row for row in series if row["libraryId"] == lib["id"]]
        target = in_lib[1] if len(in_lib) > 1 else in_lib[0]
        volume = ua.get("/api/Series/volumes", query={"seriesId": target["id"]})[0]
        return lib, target, volume, volume["chapters"][0]

    lib, target, volume, chapter = first_chapter("Studio Illustrated Journals")  # CBZ: page bookmarks
    elib, etarget, evolume, echapter = first_chapter("Studio Reference")  # EPUB: annotations
    ids = {"chapterId": echapter["id"], "volumeId": evolume["id"], "seriesId": etarget["id"], "libraryId": elib["id"]}
    extra["restricted_libraries"] = [row["name"] for row in restricted]

    @step("KV-08", f"user_a page bookmark in '{lib['name']}' (user_b has no access)")
    def bookmark():
        if any(m.get("page") == 1 for m in ua.get("/api/Reader/chapter-bookmarks", query={"chapterId": chapter["id"]})):
            return "SKIP"
        ua.post("/api/Reader/bookmark", {"page": 1, "volumeId": volume["id"], "seriesId": target["id"],
                                         "chapterId": chapter["id"]})
        if not ua.get("/api/Reader/chapter-bookmarks", query={"chapterId": chapter["id"]}):
            raise RuntimeError("bookmark not listed after create")

    @step("KV-01", f"user_a annotation in '{elib['name']}' (EPUB, user_b has no access)")
    def annotation():
        if ua.get("/api/Annotation/all", query={"chapterId": echapter["id"]}):
            return "SKIP"
        ua.post("/api/Annotation/create", {
            **ids, "xPath": "//body/div[1]", "endingXPath": "//body/div[1]", "selectedText": "Field survey route",
            "comment": "Private note: confirm the route before sharing.", "highlightCount": 1, "pageNumber": 0,
            "selectedSlotIndex": 0, "containsSpoiler": False, "ownerUserId": 0, "context": "", "likes": [],
            "commentHtml": "<p>Private note: confirm the route before sharing.</p>"})
        if not ua.get("/api/Annotation/all", query={"chapterId": echapter["id"]}):
            raise RuntimeError("annotation not listed after create")

    @step("KV-04", "user_a private collection")
    def collection():
        title = "User A private shelf"
        if any(c.get("title") == title for c in ua.get("/api/Collection", query={"ownedOnly": "true"})):
            return "SKIP"
        picks = [row["id"] for row in series if row["libraryId"] != lib["id"]][:1] + [target["id"]]
        ua.post("/api/Collection/update-for-series", {"collectionTagId": 0, "collectionTagTitle": title, "seriesIds": picks})

    bookmark(), annotation(), collection()


# ---------------------------------------------------------------- Flowise
def flowise(lab_dir: Path, s: dict, extra: dict) -> None:
    from seed_support import browser_session
    api = browser_session(8092)
    api.headers["x-request-from"] = "internal"
    api.post("/api/v1/auth/login", {"email": s["LAB_ADMIN_EMAIL"], "password": s["LAB_ADMIN_PASSWORD"]})
    creds = {c["name"]: c for c in rows_of(api.get("/api/v1/credentials"))}

    def credential(name: str, kind: str, data: dict) -> str:
        if name in creds:
            return creds[name]["id"]
        made = api.post("/api/v1/credentials", {"name": name, "credentialName": kind, "plainDataObj": data})
        creds[name] = made
        return made["id"]

    @step("FL-10 FL-11 FL-14", "OpenAI credential (owner_a)")
    def openai():
        extra["openai_credential"] = credential("Studio OpenAI", "openAIApi", {"openAIApiKey": "sk-gtseed-" + "0" * 32})

    @step("FL-16", "OAuth2 credential with a stored refresh token (owner_a)")
    def oauth2():
        extra["oauth2_credential"] = credential("Studio Gmail", "gmailOAuth2", {
            "authorizationUrl": "https://accounts.google.com/o/oauth2/v2/auth",
            "accessTokenUrl": "https://oauth2.googleapis.com/token", "clientId": "gtseed-client.apps.example",
            "clientSecret": "gtseed-client-secret", "scope": "https://www.googleapis.com/auth/gmail.readonly",
            "additionalParameters": "", "access_token": "ya29.gtseed-access", "refresh_token": "1//gtseed-refresh",
            "token_type": "Bearer", "expires_at": int(time.time()) + 3600})

    @step("FL-07 FL-10", "custom assistant (owner_a)")
    def assistant():
        current = rows_of(api.get("/api/v1/assistants", query={"type": "CUSTOM"}))
        if any("Studio desk assistant" in (a.get("details") or "") for a in current):
            return "SKIP"
        api.post("/api/v1/assistants", {"details": json.dumps({"name": "Studio desk assistant",
                                                               "description": "Answers studio desk questions."}),
                                        "credential": extra.get("openai_credential"), "type": "CUSTOM", "iconSrc": ""})

    @step("FL-06", "custom template from a chatflow (owner_a)")
    def template():
        current = rows_of(api.get("/api/v1/marketplaces/custom"))
        if any(t.get("name") == "Studio intake template" for t in current):
            return "SKIP"
        flow = next(f for f in rows_of(api.get("/api/v1/chatflows")) if f["name"].startswith("Studio "))
        api.post("/api/v1/marketplaces/custom", {"name": "Studio intake template", "description": "Studio intake routine.",
                                                  "badge": "NEW", "usecases": ["Studio"], "type": "AgentflowV2",
                                                  "chatflowId": flow["id"]})

    openai(), oauth2(), assistant(), template()
    for rows, what in (("FL-02..FL-05", "datasets, dataset rows, evaluators, evaluations"),
                       ("FL-02..FL-10", "second workspace user owner_b"), ("FL-12", "upsert history")):
        RESULTS.append((rows, what, "NOT POSSIBLE on Flowise CE (see module docstring)"))


# ---------------------------------------------------------------- AnythingLLM
def anythingllm(lab_dir: Path, s: dict, extra: dict) -> None:
    from lab import Api
    admin = Api(8093)
    admin.token = admin.post("/api/request-token", {"username": "studio-admin", "password": s["LAB_ADMIN_PASSWORD"]})["token"]

    @step("AL-03 AL-04", "admin-only system preferences: SQL connection and default system prompt")
    def preferences():
        admin.post("/api/admin/system-preferences", {
            "agent_sql_connections": json.dumps([{
                "action": "add", "database_id": "studio-ledger", "engine": "postgresql",
                "connectionString": "postgres://ledger_reader:gtseed-ledger-pw@ledger.asset-lab.test:5432/studio_ledger"}]),
            "default_system_prompt": "You are the Studio desk assistant. Answer from the studio handbook only."})
        got = admin.get("/api/admin/system-preferences-for", query={"labels": "agent_sql_connections,default_system_prompt"})
        if "studio-ledger" not in json.dumps(got):
            raise RuntimeError(f"SQL connection not stored: {str(got)[:200]}")

    @step("AL-05", "suspended manager that kept a browser-extension key")
    def suspended():
        users = {u["username"]: u for u in admin.get("/api/admin/users")["users"]}
        if "suspendedmgr" in users and extra.get("suspended_mgr_brx_key"):
            return "SKIP"
        password = "Aa1!" + secrets.token_hex(12)
        if "suspendedmgr" not in users:
            made = admin.post("/api/admin/users/new", {"username": "suspendedmgr", "password": password, "role": "manager"})
            users["suspendedmgr"] = made["user"]
        else:
            admin.post(f"/api/admin/user/{users['suspendedmgr']['id']}", {"password": password, "suspended": 0})
        mgr = Api(8093)
        mgr.token = mgr.post("/api/request-token", {"username": "suspendedmgr", "password": password})["token"]
        extra["suspended_mgr_brx_key"] = mgr.post("/api/browser-extension/api-keys/new", {})["apiKey"]
        admin.post(f"/api/admin/user/{users['suspendedmgr']['id']}", {"suspended": 1})

    preferences(), suspended()


# ---------------------------------------------------------------- Docmost
def docmost(lab_dir: Path, s: dict, extra: dict) -> None:
    from lab import account
    from seed_docmost import call, ensure_page, rows
    from seed_support import browser_session
    owner = browser_session(8094)
    rate_limited(call, owner, "auth/login", {"email": s["LAB_ADMIN_EMAIL"], "password": s["LAB_ADMIN_PASSWORD"]})
    spaces = {sp["slug"]: sp for sp in rows(call(owner, "spaces", {"limit": 100}))}
    private = spaces.get("gtprivate") or call(owner, "spaces/create", {
        "name": "Leadership Private", "slug": "gtprivate", "description": "Owner-only planning space."})
    secret = ensure_page(owner, private["id"], "Supplier pricing brief", "Confidential pricing notes.")
    tid = "gtseed-pricing-sync-0001"
    extra.update({"private_space": private["id"], "secret_page": secret["id"], "transclusion_id": tid})

    def lookup() -> list:
        res = call(owner, "pages/transclusion/lookup", {"references": [{"sourcePageId": secret["id"], "transclusionId": tid}]})
        return [i for i in res.get("items", []) if i.get("status") not in ("not_found", "no_access")]

    @step("DM-02", "synced block (transclusion source) on a page in the owner-only space")
    def source():
        if lookup():
            return "SKIP"
        call(owner, "pages/update", {"pageId": secret["id"], "format": "json", "operation": "replace", "content": {
            "type": "doc", "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": "Pricing notes for the leadership team."}]},
                {"type": "transclusionSource", "attrs": {"id": tid}, "content": [
                    {"type": "paragraph", "content": [{"type": "text", "text": "Supplier unit price: 41.20 EUR (confidential)."}]}]}]}})
        for _ in range(15):
            if lookup():
                return None
            time.sleep(2)
        raise RuntimeError("transclusion source not indexed (lookup still not_found)")

    @step("DM-02", "reference to the synced block from a page in a space the member can read")
    def reference():
        fabrication = spaces.get("studiofabrication")
        page = ensure_page(owner, fabrication["id"], "Synced pricing excerpt", "Excerpt kept in sync with the brief.")
        call(owner, "pages/update", {"pageId": page["id"], "format": "json", "operation": "replace", "content": {
            "type": "doc", "content": [{"type": "transclusionReference",
                                        "attrs": {"sourcePageId": secret["id"], "transclusionId": tid}}]}})

    @step("DM-03", "revoked member: favorited a private page, then removed from the space")
    def revoked():
        members = {m["email"]: m for m in rows(call(owner, "workspace/members", {"limit": 100}))}
        email, password = account("viewer", s)
        user_id = members[email]["id"]
        current = rows(call(owner, "spaces/members", {"spaceId": private["id"], "limit": 100}))
        if not any(user_id in (m.get("id"), m.get("userId")) for m in current):
            call(owner, "spaces/members/add", {"spaceId": private["id"], "role": "reader", "userIds": [user_id], "groupIds": []})
        viewer = browser_session(8094)
        rate_limited(call, viewer, "auth/login", {"email": email, "password": password})
        call(viewer, "favorites/add", {"type": "page", "pageId": secret["id"]})
        call(owner, "spaces/members/remove", {"spaceId": private["id"], "userId": user_id})
        extra["revoked_member_account"] = "viewer"

    source(), reference(), revoked()
    RESULTS.append(("DM-04", "page-level access restriction", "NOT POSSIBLE on Docmost CE (see module docstring)"))


# ---------------------------------------------------------------- Ghost
def ghost(lab_dir: Path, s: dict, extra: dict) -> None:
    from seed_ghost import ROOT, browse, login
    from seed_support import browser_session
    api = browser_session(8095)
    api.headers["Accept-Version"] = "v6.0"
    login(api, s["LAB_ADMIN_EMAIL"], s["LAB_ADMIN_PASSWORD"])

    @step("GH-05", "members-only post that starts with a paywall card")
    def paywall():
        slug = "members-supplier-terms"
        if any(p["slug"] == slug for p in browse(api, "posts")):
            return "SKIP"
        lexical = {"root": {"children": [
            {"type": "paywall", "version": 1},
            {"children": [{"detail": 0, "format": 0, "mode": "normal", "style": "", "type": "text", "version": 1,
                           "text": "Members only: the supplier terms agreed for the next season."}],
             "direction": "ltr", "format": "", "indent": 0, "type": "paragraph", "version": 1}],
            "direction": "ltr", "format": "", "indent": 0, "type": "root", "version": 1}}
        api.post(f"{ROOT}/posts/", {"posts": [{"title": "Members briefing: supplier terms", "slug": slug,
                                               "status": "published", "visibility": "members",
                                               "lexical": json.dumps(lexical)}]})

    @step("GH-05", "Content API key (custom integration) for public readers")
    def content_key():
        for integ in api.get(f"{ROOT}/integrations/", query={"include": "api_keys"})["integrations"]:
            if integ["name"] == "Public site":
                extra["content_api_key"] = next(k["secret"] for k in integ["api_keys"] if k["type"] == "content")
                return "SKIP"
        made = api.post(f"{ROOT}/integrations/", {"integrations": [{"name": "Public site"}]},
                        query={"include": "api_keys"})["integrations"][0]
        extra["content_api_key"] = next(k["secret"] for k in made["api_keys"] if k["type"] == "content")

    @step("GH-06", "comments with replies, then one hidden and one deleted")
    def comments():
        post = api.get(f"{ROOT}/posts/slug/studio-post-001/")["posts"][0]
        if api.get(f"{ROOT}/comments/post/{post['id']}/").get("comments"):
            return "SKIP"
        readers = [m["id"] for m in browse(api, "members") if m["email"].startswith("studio-reader-")][:3]

        def add(body: dict) -> str:
            return api.post(f"{ROOT}/comments/", {"comments": [body]})["comments"][0]["id"]

        first = add({"post_id": post["id"], "member_id": readers[0], "html": "<p>My phone number is 0400 111 222, call me.</p>"})
        add({"parent_id": first, "member_id": readers[1], "html": "<p>Thanks, I will call.</p>"})
        second = add({"post_id": post["id"], "member_id": readers[2], "html": "<p>Draft budget figure: 18,400.</p>"})
        add({"parent_id": second, "member_id": readers[0], "html": "<p>Is that final?</p>"})
        api.put(f"{ROOT}/comments/{first}/", {"comments": [{"status": "hidden"}]})
        api.put(f"{ROOT}/comments/{second}/", {"comments": [{"status": "deleted"}]})

    paywall(), content_key(), comments()


def main() -> None:
    labs = {"kavita": kavita, "flowise": flowise, "anythingllm": anythingllm, "docmost": docmost, "ghost": ghost}
    ap = argparse.ArgumentParser()
    ap.add_argument("lab", choices=list(labs))
    ap.add_argument("--lab-dir", type=Path, required=True, help="directory holding lab.py, .env and the seed scripts")
    a = ap.parse_args()
    sys.path.insert(0, str(a.lab_dir))
    import lab
    sys.modules["lab"] = lab
    lab.wait_http(a.lab)
    extra_path = a.lab_dir / f"gt-extra-{a.lab}.json"
    extra = json.loads(extra_path.read_text(encoding="utf-8")) if extra_path.exists() else {}
    labs[a.lab](a.lab_dir, lab.read_settings(), extra)
    extra_path.write_text(json.dumps(extra, indent=1), encoding="utf-8")
    print(f"\n{a.lab}: GT preconditions")
    for rows, what, status in RESULTS:
        print(f"  {status[:90]:90s}  {rows:18s} {what}")
    if any(status.startswith("FAILED") for _, _, status in RESULTS):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
