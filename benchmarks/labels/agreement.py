"""Agreement between the two blind labelers, and the consensus label per sheet row.

    python benchmarks/labels/agreement.py
writes benchmarks/labels/nhan-dong-thuan.csv (stt, claude, gemini, consensus) and prints Cohen's kappa.
"""
from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
LABELS = ("LOI", "KHONG_LOI", "CHUA_RO")


def _read(*names: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in names:
        with (HERE / name).open(encoding="utf-8-sig") as fh:
            for row in csv.DictReader(fh):
                out[row["stt"].strip()] = row["nhan"].strip().upper()
    return out


def cohen_kappa(pairs: list[tuple[str, str]]) -> float:
    n = len(pairs)
    observed = sum(a == b for a, b in pairs) / n
    left, right = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    expected = sum(left[k] * right[k] for k in LABELS) / (n * n)
    return (observed - expected) / (1 - expected) if expected < 1 else 1.0


def main() -> None:
    claude = _read("nhan-agent-mealie.csv", "nhan-agent-khac.csv")
    gemini = _read("nhan-gemini.csv")
    rows = sorted(set(claude) & set(gemini), key=int)
    pairs = [(claude[s], gemini[s]) for s in rows]
    print(f"rows {len(rows)}  agree {sum(a == b for a, b in pairs)}  kappa {cohen_kappa(pairs):.3f}")
    print("confusion (claude, gemini):", dict(Counter(pairs)))
    with (HERE / "nhan-dong-thuan.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["stt", "claude", "gemini", "dong_thuan"])
        for s, (a, b) in zip(rows, pairs, strict=True):
            w.writerow([s, a, b, a if a == b else "LECH"])


if __name__ == "__main__":
    main()
