"""Architectural smoke & dependency-boundary tests.

These tests enforce the three iron rules of falsifyREST v2 from Batch 1 onward:
1. Every module in the 5-layer tree imports cleanly with no circular imports.
2. ``substrate`` never imports any higher layer.
3. ``verdict.adjudicator`` never imports ``priors``, ``llm_proposer``, or ``httpx``.
4. ``global_oracles`` never imports ``engine`` or ``httpx`` (strictly passive).
"""
from __future__ import annotations

import ast
import importlib
import re
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "falsifyrest"

EXPECTED_MODULES = [
    "falsifyrest",
    "falsifyrest.cli",
    "falsifyrest.config",
    "falsifyrest.pipeline",
    "falsifyrest.substrate",
    "falsifyrest.substrate.models",
    "falsifyrest.substrate.openapi",
    "falsifyrest.substrate.http_client",
    "falsifyrest.substrate.budget",
    "falsifyrest.substrate.sanitizer",
    "falsifyrest.grounding",
    "falsifyrest.grounding.identity",
    "falsifyrest.grounding.labsetup",
    "falsifyrest.grounding.acquisition",
    "falsifyrest.grounding.seed_pool",
    "falsifyrest.grounding.llm_proposer",
    "falsifyrest.engine",
    "falsifyrest.engine.experiment",
    "falsifyrest.engine.fixtures",
    "falsifyrest.engine.observer",
    "falsifyrest.engine.queries",
    "falsifyrest.grid",
    "falsifyrest.grid.axes",
    "falsifyrest.grid.hypotheses",
    "falsifyrest.grid.predictions",
    "falsifyrest.grid.primitives",
    "falsifyrest.grid.selector",
    "falsifyrest.grid.resolver",
    "falsifyrest.global_oracles",
    "falsifyrest.global_oracles.role_lattice",
    "falsifyrest.global_oracles.subject_exposure",
    "falsifyrest.verdict",
    "falsifyrest.verdict.adjudicator",
    "falsifyrest.verdict.scorer",
    "falsifyrest.verdict.reporter",
    "falsifyrest.priors",
    "falsifyrest.priors.naming",
    "falsifyrest.priors.safety",
]


def _imported_modules(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_all_expected_modules_import_cleanly() -> None:
    root_pkg = importlib.import_module("falsifyrest")
    assert Path(root_pkg.__file__).resolve().is_relative_to(SRC_ROOT)
    for mod in EXPECTED_MODULES:
        imported = importlib.import_module(mod)
        assert imported is not None


def test_substrate_does_not_import_higher_layers() -> None:
    forbidden = (
        "falsifyrest.grounding",
        "falsifyrest.engine",
        "falsifyrest.grid",
        "falsifyrest.global_oracles",
        "falsifyrest.verdict",
        "falsifyrest.pipeline",
        "falsifyrest.cli",
    )
    for py_file in (SRC_ROOT / "substrate").glob("*.py"):
        imports = _imported_modules(py_file)
        bad = [imp for imp in imports if imp.startswith(forbidden)]
        assert not bad, f"{py_file.name} imports forbidden higher layer(s): {bad}"


def test_adjudicator_firewall_is_pure_and_isolated() -> None:
    adjudicator = SRC_ROOT / "verdict" / "adjudicator.py"
    imports = _imported_modules(adjudicator)
    forbidden = (
        "httpx",
        "requests",
        "falsifyrest.priors",
        "falsifyrest.grounding.llm_proposer",
        "falsifyrest.engine",
    )
    bad = [imp for imp in imports if imp.startswith(forbidden)]
    assert not bad, f"verdict/adjudicator.py violates firewall: {bad}"


def test_global_oracles_are_strictly_passive() -> None:
    forbidden = ("httpx", "requests", "falsifyrest.engine", "falsifyrest.substrate.http_client")
    for py_file in (SRC_ROOT / "global_oracles").glob("*.py"):
        imports = _imported_modules(py_file)
        bad = [imp for imp in imports if imp.startswith(forbidden)]
        assert not bad, f"global_oracles/{py_file.name} must stay passive, imports: {bad}"


MAX_FILE_LINES = 800
OVERSIZE_ALLOWLIST: frozenset[str] = frozenset()


def test_src_files_stay_under_line_limit() -> None:
    too_long = []
    for py_file in SRC_ROOT.rglob("*.py"):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        n = len(py_file.read_text(encoding="utf-8").splitlines())
        if n > MAX_FILE_LINES and rel not in OVERSIZE_ALLOWLIST:
            too_long.append(f"{rel}: {n} lines")
    assert not too_long, "Source files over the line limit: " + ", ".join(too_long)


def test_zero_lab_hardcoding_in_src() -> None:
    forbidden_re = re.compile(
        r"(?i)(memos|lunary|kimai|snipe|crapi|paperless|selectlist|timesheet|shortcut|organizer"
        r"|open-?webui|nocodb|mealie|vikunja|immich|gitea"
        # Field and route vocabulary of individual development labs (generic rules only in src/).
        r"|recipe|cookbook|household|album|asset_tag|fk_model|knowledge_id|channel_id|warranty|webhook)"
    )
    hits: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        for lineno, line in enumerate(py_file.read_text(encoding="utf-8").splitlines(), start=1):
            if forbidden_re.search(line):
                hits.append(f"{py_file.relative_to(SRC_ROOT)}:{lineno}: {line.strip()}")
    assert not hits, "Found forbidden benchmark/lab hardcoding in src/:\n" + "\n".join(hits)


MAX_FUNCTION_LINES = 80
# Functions still above the limit; remove an entry when its function is split. The list may only shrink.
LONG_FUNCTION_ALLOWLIST: frozenset[str] = frozenset(
    {
        "config.py::load_config",
        "engine/experiment_actions.py::run_post_action",
        "engine/experiment_actions.py::run_association",
        "engine/experiment_core.py::run_read",
        "engine/experiment_core.py::run_write",
        "engine/experiment_delete.py::run_delete",
        "engine/experiment_fk.py::run_fk_create",
        "engine/experiment_fk.py::run_fk_update",
        "engine/fixture_payloads.py::repair_payload_from_error",
        "engine/fixtures.py::mutate_fixture",
        "global_oracles/role_lattice.py::_build_tenant_matrices",
        "global_oracles/role_lattice.py::_detect_concept_splits",
        "global_oracles/role_lattice.py::_detect_mutation_concept_splits",
        "global_oracles/subject_exposure.py::analyze_subject_exposure",
        "grid/resolver.py::resolve_association_case",
        "grid/resolver_scope.py::_resolve_scope",
        "grounding/acquisition.py::acquire_live_seeds",
        "grounding/harvest_dictionary.py::harvest_layered_response_dict",
        "grounding/harvest_embedded.py::harvest_embedded_children",
        "grounding/harvest_nested.py::harvest_nested_children",
        "grounding/harvest_query.py::harvest_query_scoped_collections",
        "grounding/llm_proposer.py::build_structural_graph",
        "grounding/llm_proposer.py::_invoke_json",
        "grounding/llm_proposer.py::propose_from_structural_graph",
        "pipeline.py::run_scan",
        "stages/cross_parent.py::stage_cross_parent_and_fk_read",
        "stages/fk_injection.py::stage_fk_injection",
        "stages/grounding.py::stage_grounding",
        "stages/mutation_grid.py::stage_mutation_grid",
        "stages/read_grid.py::stage_read_grid",
        "stages/zero_param.py::probe_zero_param_functions",
        "substrate/http_client.py::send",
        "substrate/openapi.py::generate_payload",
        "verdict/reporter.py::render_markdown_report",
    }
)


def test_functions_stay_under_line_limit() -> None:
    too_long = []
    for py_file in SRC_ROOT.rglob("*.py"):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        for node in ast.walk(ast.parse(py_file.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                n = node.end_lineno - node.lineno + 1
                if n > MAX_FUNCTION_LINES and f"{rel}::{node.name}" not in LONG_FUNCTION_ALLOWLIST:
                    too_long.append(f"{rel}::{node.name}: {n} lines")
    assert not too_long, "Functions over the line limit: " + ", ".join(too_long)


def test_only_the_adjudicator_assigns_verdicts() -> None:
    """Stages measure; only verdict/adjudicator.py turns evidence into a Verdict (the one-rule firewall)."""
    hits: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        if rel == "verdict/adjudicator.py":
            continue
        for node in ast.walk(ast.parse(py_file.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.keyword)
                and node.arg == "verdict"
                and isinstance(node.value, ast.Attribute)
                and isinstance(node.value.value, ast.Name)
                and node.value.value.id == "Verdict"
            ):
                hits.append(f"{rel}:{node.lineno}")
    assert not hits, "Verdicts assigned outside the adjudicator: " + ", ".join(hits)


def test_no_module_level_word_lists_outside_priors_reach_stages() -> None:
    """Stage modules hold no word lists of their own: every name prior they use comes from priors/."""
    hits: list[str] = []
    for py_file in sorted((SRC_ROOT / "stages").glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if isinstance(value, ast.Call) and value.args:
                    value = value.args[0]
                if isinstance(value, (ast.Set, ast.Tuple, ast.List)) and len(value.elts) >= 3 and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts
                ):
                    hits.append(f"stages/{py_file.name}:{node.lineno}")
    assert not hits, "Word lists defined in stages/ instead of priors/vocabulary.py: " + ", ".join(hits)
