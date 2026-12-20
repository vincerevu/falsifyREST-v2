"""Stage 4: the passive role-lattice and subject-exposure oracles over all observations."""
from __future__ import annotations

from typing import Any

from falsifyrest.config import RunConfig
from falsifyrest.global_oracles.object_exposure import analyze_object_exposure
from falsifyrest.global_oracles.role_lattice import analyze_role_lattice
from falsifyrest.global_oracles.subject_exposure import analyze_subject_exposure
from falsifyrest.substrate.http_client import HTTPClient
from falsifyrest.substrate.models import (
    CaseResult,
    Resource,
)
from falsifyrest.verdict.adjudicator import (
    adjudicate_object_exposure,
    adjudicate_role_anomaly,
    adjudicate_subject_exposure,
)


def stage_global_oracles(
    *,
    config: RunConfig,
    client: HTTPClient,
    verified_identities: dict[str, Any],
    cases: list[CaseResult],
    seeds: list[Resource] | None = None,
) -> None:
    """Stage 4: Passive Role Lattice, Subject Exposure and Object Exposure (0 extra HTTP requests)."""
    server_roles = {
        name: ident.server_role for name, ident in verified_identities.items() if ident.server_role
    }
    if config.global_oracles.role_lattice:
        for anomaly in analyze_role_lattice(
            observations=client.ledger,
            actors=client.actors,
            server_roles=server_roles,
        ):
            cases.append(adjudicate_role_anomaly(anomaly))

    if config.global_oracles.subject_exposure:
        id_values = {name: ident.unique_values for name, ident in verified_identities.items()}
        verified_principals = {name: ident.principal for name, ident in verified_identities.items() if ident.principal}
        for event in analyze_subject_exposure(
            observations=client.ledger,
            actors=client.actors,
            identity_values=id_values,
            server_roles=server_roles,
            verified_principals=verified_principals,
        ):
            cases.append(adjudicate_subject_exposure(event))

    if config.global_oracles.object_exposure and seeds:
        for obj_event in analyze_object_exposure(
            observations=client.ledger, actors=client.actors, seeds=seeds,
            skip_public=config.grid.fp_skip_public_objects,
            not_found_proof=config.grid.fp_not_found_needs_existence,
        ):
            cases.append(adjudicate_object_exposure(obj_event))
