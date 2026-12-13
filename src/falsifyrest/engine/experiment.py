"""Unified ExperimentRunner: provision -> control -> repeat(treatment) -> observe -> cleanup."""
from __future__ import annotations

from falsifyrest.engine.experiment_fk import ForeignKeyExperiments


class ExperimentRunner(ForeignKeyExperiments):
    """Single controlled-experiment execution engine shared by all grid cells."""











