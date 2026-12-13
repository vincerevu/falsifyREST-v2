"""Compare the case verdicts of two v2 runs (same lab): equal case sets and verdicts mean equal behaviour.

  python benchmarks/compare_runs.py <artifacts dir A> <artifacts dir B>
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


def _cases(art: Path) -> dict[str, tuple]:
    return {c["case_id"]: (c["verdict"], c.get("reason")) for c in json.loads((art / "results.json").read_text(encoding="utf-8"))}


def _profile(art: Path) -> Counter:
    """Verdicts per (operation, tester, verdict, reason), ignoring resource ids that differ between seedings."""
    return Counter((c["operation"], c.get("tester"), c["verdict"], c.get("reason"))
                   for c in json.loads((art / "results.json").read_text(encoding="utf-8")))


def main() -> None:
    pa, pb = (_profile(Path(p)) for p in sys.argv[1:3])
    print("id-insensitive profile:", "IDENTICAL" if pa == pb else
          {"only_a": list((pa - pb).items())[:8], "only_b": list((pb - pa).items())[:8]})
    a, b = (_cases(Path(p)) for p in sys.argv[1:3])
    common = set(a) & set(b)
    diff = sorted(k for k in common if a[k] != b[k])
    print(json.dumps({"cases_a": len(a), "cases_b": len(b), "common": len(common), "verdict_diffs": len(diff),
                      "only_a": sorted(set(a) - set(b))[:10], "only_b": sorted(set(b) - set(a))[:10],
                      "diff_examples": [(k, a[k], b[k]) for k in diff[:10]]}, indent=1))


if __name__ == "__main__":
    main()
