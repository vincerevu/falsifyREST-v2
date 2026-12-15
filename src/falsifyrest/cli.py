"""CLI entrypoint: ``falsifyrest scan`` and ``falsifyrest setup``."""
from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from falsifyrest.config import load_config
from falsifyrest.grounding.labsetup import seed_baseline_environment
from falsifyrest.pipeline import run_scan
from falsifyrest.priors.naming import NamePriors
from falsifyrest.priors.safety import is_protected_operation
from falsifyrest.substrate.budget import Deadline, RequestBudget
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.openapi import load_openapi

app = typer.Typer(
    name="falsifyrest",
    help="Black-box REST authorization falsification via a 4-axis evidence grid (v2).",
    no_args_is_help=True,
)
console = Console()


@app.command("scan")
def scan_command(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to run YAML config.")],
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Override output directory.")] = None,
    max_requests: Annotated[int | None, typer.Option("--max-requests", help="Request budget (default 20000).")] = None,
    timeout_seconds: Annotated[
        float | None, typer.Option("--timeout-seconds", help="Wall-clock limit in seconds (default 1800).")
    ] = None,
) -> None:
    """Run the 5-stage black-box authorization scan and save sanitized results."""
    cfg = load_config(config, output_override=output, max_requests=max_requests, timeout_seconds=timeout_seconds)
    summary = run_scan(cfg)

    table = Table(title="falsifyREST v2 — Findings Summary")
    table.add_column("ID", style="cyan")
    table.add_column("Operation", style="bold")
    table.add_column("Tester")
    table.add_column("Basis")
    table.add_column("Tier")
    table.add_column("Confidence", justify="right")

    for f in summary.findings:
        table.add_row(
            f.finding_id,
            f.operation,
            f.tester,
            f.violation_basis.value,
            f.evidence_tier.value,
            str(f.confidence),
        )

    console.print(table)
    console.print(
        f"Cases: {len(summary.cases)} | Official Findings: {len(summary.findings)} | "
        f"Requests: {summary.budget_summary['used']}/{summary.budget_summary['limit']}"
    )
    console.print(f"Report written to: {summary.output_paths['report']}")


@app.command("setup")
def setup_command(
    config: Annotated[Path, typer.Option("--config", "-c", help="Path to run YAML config.")],
    per_actor: Annotated[int, typer.Option("--per-actor", help="Baseline items to create per actor.")] = 1,
) -> None:
    """Seed minimal baseline objects per actor on a fresh disposable staging target."""
    cfg = load_config(config)
    if not cfg.target.disposable:
        console.print("[red]Refusing setup: target.disposable must be true in config.[/red]")
        raise typer.Exit(code=1)

    openapi = load_openapi(cfg.target.openapi, trust_security=cfg.target.spec_authoritative)
    with HTTPClient(
        base_url=cfg.target.base_url,
        actors=list(cfg.actors),
        budget=RequestBudget(limit=cfg.budget.max_requests),
        deadline=Deadline(timeout_seconds=cfg.budget.timeout_seconds),
        openapi=openapi,
        is_protected=lambda m, p: is_protected_operation(m, p, explicit_protected=cfg.safety.protected_operations),
    ) as client:
        report = seed_baseline_environment(
            client=client,
            openapi=openapi,
            priors=NamePriors(enabled=cfg.priors.enable_name_priors),
            per_actor_limit=per_actor,
        )
    console.print(f"Baseline setup complete: created {report.created_count} objects.")
