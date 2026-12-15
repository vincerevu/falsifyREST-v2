"""Build benchmarks/gt/dev9.json, the ground truth of the nine development labs, from the source documents.

Sources (read only): the v1 repository's benchmark tables for Memos, Lunary, Kimai and Snipe-IT (parsed with the
v1 parser so row ids, categories and per-row evidence requirements stay identical to the v1 scorer), and the
Q4/2024 table for Open WebUI, NocoDB, Mealie, Vikunja and Immich. Q4 rows whose code does not exist at the lab's
tag (checked against the source inside the lab containers) are kept with status "absent_at_tag" so they are
reported but never counted in recall.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

V1 = Path(r"D:\Research\falsifyREST")
Q4_GT = Path(r"D:\Research\GT-heldout-Q4-2024-REST-Authorization.md")
OUT = Path(__file__).with_name("dev9.json")
sys.path.insert(0, str(V1))
sys.path.insert(0, str(Path(__file__).parent))
import attackers  # noqa: E402
from benchmarks.evaluation import oracle_ablation as oa  # noqa: E402

V1_SOURCES = {
    "memos": (V1 / "docs/research/paper-benchmark-relabel-proposed-20261122.md", "M"),
    "lunary": (V1 / "docs/research/paper-benchmark-relabel-proposed-20261122.md", "L"),
    "kimai": (V1 / "labs/kimai/gt-250-benchmark.md", "T"),
    "snipeit": (V1 / "labs/snipe-it/gt-503-benchmark.md", "A"),
}
Q4_PREFIX = {"OW": "openwebui", "NC": "nocodb", "ML": "mealie", "VK": "vikunja", "IM": "immich"}
# Code for these rows is absent at the lab's pinned tag (route, field or role does not exist there).
Q4_ABSENT_AT_TAG = {"OW-03", "OW-05", "OW-06", "OW-07", "NC-08", "NC-11", "IM-01", "IM-02", "IM-03", "IM-05"}

# Endpoints as they appear in the scanned OpenAPI spec of the lab's tag, where the table names them differently
# (Open WebUI mounts retrieval under /retrieval/api/v1; the NocoDB comment item path is singular; the table's
# shorthand "GET/PATCH/DELETE /x" and "· /mm/{id}" lists are spelled out).
Q4_ENDPOINTS = {
    "OW-02": [["GET", "/retrieval/api/v1"]],
    "OW-04": [["POST", "/retrieval/api/v1/process/web"]],
    "OW-08": [["POST", "/retrieval/api/v1/query/doc"], ["POST", "/retrieval/api/v1/query/collection"]],
    "NC-04": [["POST", "/api/v2/jobs/{}"]],
    "NC-06": [["GET", "/api/v2/meta/comments"], ["PATCH", "/api/v2/meta/comment/{}"],
              ["DELETE", "/api/v2/meta/comment/{}"]],
    "NC-09": [["GET", "/api/v2/public/shared-view/{}/rows/{}/{}/{}"], ["GET", "/api/v2/public/shared-view/{}/nested/{}"]],
    "ML-11": [["POST", "/api/organizers/tools"], ["PUT", "/api/organizers/tools/{}"],
              ["DELETE", "/api/organizers/tools/{}"], ["POST", "/api/units"], ["PUT", "/api/units/{}"],
              ["DELETE", "/api/units/{}"]],
}


def _q4_category(bug_type: str) -> str:
    t = bug_type.lower()
    kinds = [k for k, word in (("NOAUTH", "noauth"), ("BFLA", "bfla"), ("BOLA", "bola"), ("FIELD_EXPOSURE", "exposure"))
             if word in t]
    if kinds == ["NOAUTH"]:
        return "NOAUTH"
    if "BOLA" in kinds:
        return "BOLA"
    if "BFLA" in kinds:
        return "BFLA"
    return kinds[0] if kinds else "UNKNOWN"


def _v1_rows() -> list[dict]:
    rows = []
    for lab, (doc, prefix) in V1_SOURCES.items():
        parsed, labels = oa.parse_benchmark(doc.read_text(encoding="utf-8"))
        for r in parsed:
            if not r["id"].startswith(prefix):
                continue
            a = oa.annotate_benchmark(r)
            req = a.get("requirement")
            rows.append({"id": r["id"], "lab": lab, "endpoints": [[r["method"], r["template"]]],
                         "category": a["category"], "bug_type": r["bug_type"],
                         "requires_any_evidence": list(req["any_of"]) if req else [],
                         "status": "valid", "source": f"{doc.name}:{r['line']}"})
        for lb in labels:
            if lb["lab"] == lab and lb["label"] == "FP":
                rows.append({"id": f"FP:{lb['method']} {lb['template']}", "lab": lab,
                             "endpoints": [[lb["method"], lb["template"]]], "category": "NOT_A_BUG",
                             "testers": lb.get("testers"), "status": "not_a_bug", "source": lb["doc"]})
    return rows


def _q4_rows() -> list[dict]:
    rows = []
    for number, line in enumerate(Q4_GT.read_text(encoding="utf-8").splitlines(), 1):
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else []
        m = re.match(r"^\*\*([A-Z]{2})-(\d+)\*\*$", cells[0]) if cells else None
        if not m:
            continue
        rid = f"{m.group(1)}-{m.group(2)}"
        endpoints = Q4_ENDPOINTS.get(rid) or [
            [meth, oa.normalize_template(path)] for meth, path in re.findall(r"`([A-Z]+)\s+([^`]+)`", cells[1])]
        rows.append({"id": rid, "lab": Q4_PREFIX[m.group(1)], "endpoints": endpoints,
                     "category": _q4_category(cells[2]), "bug_type": cells[2], "requires_any_evidence": [],
                     "status": "absent_at_tag" if rid in Q4_ABSENT_AT_TAG else "valid",
                     "source": f"{Q4_GT.name}:{number}"})
    return rows


def main() -> None:
    rows = _v1_rows() + _q4_rows()
    attackers.apply(rows)
    OUT.write_text(json.dumps({"rows": rows}, indent=1, ensure_ascii=False), encoding="utf-8")
    from collections import Counter
    print(Counter((r["lab"], r["status"]) for r in rows))


if __name__ == "__main__":
    main()
