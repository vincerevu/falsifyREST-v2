"""Attacker standing of each dev9 ground-truth row, as configured actor names of the lab.

The source tables name the attacker abstractly ("B", "viewer_a", "user_g2", "a user without assets.view"). This
file maps each row to the lab's configured actors that hold that standing, from the seed of each lab:

* Memos: B is any non-admin user other than the owner (owner_a, owner_b, lab_peer, outsider).
* Lunary: B is the other organisation (owner_b); a low role is viewer or member of org_a; NoAuth is anonymous.
* Kimai (gt-250 sections 1 and 5): team rows need teamlead_a; a regular user is user_a, user_a2, user_b (or
  teamlead_a acting on its own records).
* Snipe-IT (gt-503 section 2): reader {assets.view}, denied {}, owner_a/owner_b {assets.view} in companies A/B,
  operator (assets create/edit/checkout, users.view), auditor (assets.view/audit, users.view, reports.view),
  clerk (assets view/create/edit, accessories view/create/edit, licenses.view; no checkout, no license keys).
  The selectlist gate passes only who holds create and edit on one type (admin, operator, clerk).
* Mealie (seed_mealie.py): the config tenant is the group. admin, editor, viewer share household Family
  (editor organizes, viewer cannot; neither manages); member is another household of the same group (member_g1b);
  other is a user of another group (user_g2).
* Vikunja: owner_a is admin, viewer_a is viewer, writer_a is editor or operator, owner_b is other.
* NocoDB: owner_a is maintainer (the base creator); editor_a is editor; viewer_a is viewer or importer (commenter).
  The lab has no user outside the base, so rows that need owner_b alone cannot be matched.
* Open WebUI: every non-admin user (editor, viewer, other, auditor) stands for owner_b or a read-only viewer.
* Immich (seed_q4_immich.py): admin and editor share their libraries as partners; other is an unrelated user.

None means the row is not constrained by tester (SESSION rows: they already need revoked-credential evidence).
"""
from __future__ import annotations

MEMOS_B = ["owner_a", "owner_b", "lab_peer", "outsider"]
KIMAI_USERS = ["user_a", "user_a2", "user_b", "teamlead_a"]
SNIPE_NO_VIEW = ["denied"]
SNIPE_NO_EDIT = ["reader", "denied", "owner_a", "owner_b", "auditor"]
SNIPE_NO_SELECTLIST = ["reader", "denied", "owner_a", "owner_b", "auditor"]
OW_USERS = ["editor", "viewer", "other", "auditor"]
NC_LOW = ["viewer", "importer"]

ATTACKERS: dict[str, list[str] | None] = {
    **{f"M{i}": MEMOS_B for i in range(1, 15)},
    "L1": ["owner_b"], "L2": ["owner_b"], "L4": ["owner_b"],
    "L5": None, "L6": None, "L7": None, "L8": None,
    "L9": ["anonymous"], "L10": ["owner_b"], "L12": ["anonymous"],
    "L13": ["owner_b"], "L14": ["owner_b"], "L15": ["owner_b"], "L16": ["owner_b"], "L17": ["owner_b"],
    "L18": ["owner_b"], "L21": ["owner_b"], "L22": ["viewer", "member"], "L23": ["owner_b"],
    "L24": ["viewer", "member"], "L25": ["viewer", "member"],
    "T1": ["teamlead_a"], "T2": ["teamlead_a"], "T3": ["teamlead_a"], "T4": ["teamlead_a"], "T5": ["teamlead_a"],
    "T6": KIMAI_USERS, "T7": KIMAI_USERS, "T8": KIMAI_USERS, "T9": None, "T10": None, "T11": KIMAI_USERS,
    **{f"T{i}": ["teamlead_a"] for i in range(12, 21)},
    "A1": SNIPE_NO_VIEW, "A2": SNIPE_NO_VIEW,
    **{f"A{i}": SNIPE_NO_EDIT for i in range(3, 7)},
    "A7": ["clerk"], "A8": ["clerk"], "A9": ["clerk"], "A10": ["auditor"],
    "A11": ["clerk"], "A12": ["clerk"], "A13": ["clerk"], "A14": ["clerk"],
    **{f"A{i}": SNIPE_NO_SELECTLIST for i in range(15, 27)},
    "OW-01": OW_USERS, "OW-02": ["anonymous", *OW_USERS], "OW-04": OW_USERS, "OW-08": OW_USERS,
    "NC-01": ["editor", *NC_LOW], "NC-02": ["editor", *NC_LOW], "NC-03": ["editor", *NC_LOW], "NC-04": NC_LOW,
    "NC-05": ["maintainer", "editor", *NC_LOW], "NC-06": [], "NC-07": NC_LOW, "NC-09": ["anonymous"],
    "NC-10": ["editor", *NC_LOW, "anonymous"],
    "ML-01": ["other"], "ML-02": ["other"], "ML-03": ["other"], "ML-04": ["other", "member"],
    "ML-05": ["other"], "ML-06": ["member", "other"], "ML-07": ["editor", "viewer"],
    "ML-08": ["member", "other"], "ML-09": ["editor", "viewer", "member"], "ML-10": ["editor", "viewer", "member"],
    "ML-11": ["viewer"], "ML-12": ["editor", "viewer", "other"],
    "VK-01": ["viewer", "editor", "operator"], "VK-02": ["viewer"], "VK-03": ["other", "editor", "operator"],
    "VK-04": ["other"], "VK-05": ["other"], "VK-06": ["viewer"], "VK-07": ["viewer"], "VK-08": ["viewer"],
    "VK-09": ["viewer", "other"], "VK-10": ["other"], "VK-11": ["other"], "VK-12": ["other"],
    "IM-04": ["editor", "admin"], "IM-06": ["editor", "admin", "anonymous"],
    "IM-07": ["anonymous", "other", "operator", "viewer"],
}


def apply(rows: list[dict]) -> None:
    """Set each valid row's ``attackers`` field; every valid row must be mapped."""
    for row in rows:
        if row["status"] != "valid":
            continue
        if row["id"] not in ATTACKERS:
            raise KeyError(f"no attacker standing for {row['id']}")
        row["attackers"] = ATTACKERS[row["id"]]


if __name__ == "__main__":
    import json
    from pathlib import Path

    path = Path(__file__).with_name("dev9.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    apply(data["rows"])
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
