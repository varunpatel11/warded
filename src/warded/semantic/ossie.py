"""Apache Ossie 0.3 interchange: Ossie is the exchange format, not the authoring format.
Owner: WP-3.

Export rules: ``version: "0.3.0.dev0"``; measures become dataset-scoped metrics with
their aggregate ``expression``; simple metrics become model-scoped metrics whose
expression calls the measure (filters are folded into a CASE expression); ratio and
derived metrics become expressions over metric names; every warded extension
(domain, owner, time_grains, metric type and wiring, default_time_dimension, tags) is
kept under ``nonportable_extensions: [{vendor_name: warded, data: {...}}]`` so a round
trip is lossless. Dataset sources export as ``{kind: table, identifier: [...]}``.

Import rules: the inverse; Ossie model-scoped metrics with a single aggregate become a
measure plus a simple metric; anything not representable raises CONFIG_INVALID.
"""

from __future__ import annotations

from typing import Any

from warded.config.models import SemanticModelFile

__all__ = ["OSSIE_VERSION", "export_ossie", "import_ossie"]

OSSIE_VERSION = "0.3.0.dev0"


def export_ossie(model: SemanticModelFile) -> dict[str, Any]:
    """Return a dict that validates against the Ossie 0.3 core spec."""
    raise NotImplementedError("WP-3: export_ossie")


def import_ossie(document: dict[str, Any]) -> SemanticModelFile:
    """Convert an Ossie document (optionally carrying warded extensions) to a model file."""
    raise NotImplementedError("WP-3: import_ossie")
