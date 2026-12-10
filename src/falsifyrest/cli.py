"""CLI entrypoint: scan and setup commands."""
from __future__ import annotations

import typer

app = typer.Typer(name="falsifyrest", help="Black-box REST authorization falsification (v2).")
