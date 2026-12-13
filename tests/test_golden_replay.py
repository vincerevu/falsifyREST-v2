"""Golden snapshot: a full scan of Mini-SynthLab must keep every case result byte-identical.

Refactors are behaviour-preserving only if this snapshot does not change. Regenerate it deliberately with
``FALSIFYREST_UPDATE_GOLDEN=1`` and explain the diff in the commit message.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

from falsifyrest.pipeline import run_scan
from tests.fixtures.mini_synthlab import MiniSynthLab
from tests.test_e2e_pipeline import _make_config

GOLDEN = Path(__file__).parent / "golden" / "mini_synthlab_cases.json"


def _case_key(case: dict) -> tuple:
    return (case["operation"], case["tester"], case["case_id"])


def _snapshot(results_path: Path) -> list[dict]:
    cases = json.loads(results_path.read_text(encoding="utf-8"))
    keep = ("case_id", "operation", "tester", "owner", "verdict", "reason", "violation_basis", "evidence_tier",
            "anchors", "measurements", "confidence")
    return sorted(({k: c.get(k) for k in keep} for c in cases), key=_case_key)


def test_full_scan_matches_golden_snapshot(tmp_path: Path) -> None:
    summary = run_scan(_make_config(tmp_path), transport=httpx.MockTransport(MiniSynthLab().handler))
    actual = _snapshot(summary.output_paths["results"])
    if os.environ.get("FALSIFYREST_UPDATE_GOLDEN") == "1" or not GOLDEN.exists():
        GOLDEN.write_text(json.dumps(actual, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert actual == expected
