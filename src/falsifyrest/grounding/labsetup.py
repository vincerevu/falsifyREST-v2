"""Generic OpenAPI-driven baseline environment seeding (strictly blind to ground truth)."""
from __future__ import annotations

from dataclasses import dataclass, field

from falsifyrest.grounding.acquisition import extract_resource_id
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Probe
from falsifyrest.substrate.openapi import OpenAPISpec, generate_payload


@dataclass
class SetupReport:
    """Summary of baseline environment seeding performed before scanning."""

    created_count: int = 0
    created_by_actor: dict[str, list[str]] = field(default_factory=dict)
    skipped_operations: list[str] = field(default_factory=list)


def seed_baseline_environment(
    *,
    client: HTTPClient,
    openapi: OpenAPISpec,
    priors: NamePriors | None = None,
    per_actor_limit: int = 1,
) -> SetupReport:
    """Create minimal baseline objects for each authenticated actor across 0-param POST collections.

    Intended to be invoked once via ``falsifyrest setup`` on a fresh disposable staging target
    so every tool (falsifyREST and baselines) runs on the exact same populated snapshot.
    """
    name_priors = priors or NamePriors(enabled=True)
    report = SetupReport()
    auth_actors = [a for a in client.actors.values() if not a.anonymous]
    seq = 0

    for op in openapi.operations_by_method("POST"):
        if op.path_params:
            continue
        if name_priors.is_self_identity_path(op.path) or name_priors.is_membership_path(op.path):
            report.skipped_operations.append(op.key)
            continue
        if any(seg in op.path.lower() for seg in ("/login", "/logout", "/auth", "/register", "/token")):
            report.skipped_operations.append(op.key)
            continue

        for actor in auth_actors:
            for idx in range(per_actor_limit):
                if not client.budget.can_afford(1):
                    return report
                seq += 1
                payload = generate_payload(op.request_schema, seed=f"setup_{actor.name}_{idx + 1}")
                try:
                    obs = client.send(
                        Probe(f"setup:{actor.name}:{seq}", actor.name, "POST", op.path, body=payload, tag="labsetup")
                    )
                except ProtectedOperationError:
                    report.skipped_operations.append(op.key)
                    break
                if obs.is_2xx:
                    rid = extract_resource_id(obs.body_json) or f"created-{seq}"
                    report.created_count += 1
                    report.created_by_actor.setdefault(actor.name, []).append(f"{op.path}:{rid}")

    return report
