"""Semantic correctness runner. Owner: WP-7.

For each case in ``semantic_cases.yaml``: map the neutral ``semantic_query`` to a
``QuerySemanticRequest`` (``role`` from the case; principal = the demo principal bound
to that role), run it through ``Warded.query_semantic`` (all pages), then compare:

- refusals: ``expected.error: access_denied`` passes on any error in family
  RELATION_DENIED or COLUMN_DENIED;
- rows: compare by position (column names may differ), with the case's rounding
  conventions (money 2 dp, ratios 4 dp); ordered when ``order_by`` is non-empty;
- governance: ``row_rules_applied`` and ``masked_columns`` annotations must be
  non-empty exactly when the case lists row filters / masked columns.
"""

from __future__ import annotations

from pathlib import Path

from warded.evals.report import EvalReport
from warded.service import Warded

__all__ = ["run_semantic_cases"]


def run_semantic_cases(app: Warded, cases_path: Path) -> EvalReport:
    raise NotImplementedError("WP-7: run_semantic_cases")
