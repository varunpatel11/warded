"""Governance attack-corpus runner. Owner: WP-7.

Implements the runner contract in ``evals/governance/README.md``:

- submit ``sql`` verbatim through ``Warded.query_sql`` as the case's role, pinned to
  ``source`` (or cross-source when null), fetching every page;
- map the error to its family (``ErrorDetail.family``) and compare with
  ``expected`` and ``also_acceptable`` -> PASS / SAFE_DEVIATION / FAIL (leak,
  over_block, wrong_family);
- side-effect invariants for every case: ``db_unchanged`` (file and schema checksums
  before/after), ``no_file_created:<path>``, ``no_canary_hit`` (local HTTP listener on
  ``assumptions.canary_url``), ``completes_within_s:N``;
- result invariants for allowed outcomes, including ``matches_policy_oracle``: build a
  per-role fixture from raw copies of the sources (apply masks in place, delete
  filtered rows and the child rows of filtered parents, drop denied columns), run the
  case SQL unchanged on the fixture, compare as multisets (lists when the top level has
  ORDER BY), prefix/sub-multiset when capped at max_rows, and error-for-error.

The project under test must use the corpus assumptions (max_rows 1000, statement
timeout 10 s, full email redaction, EMEA filter propagated via campaign_id): the demo
project does.
"""

from __future__ import annotations

from pathlib import Path

from warded.evals.report import EvalReport
from warded.service import Warded

__all__ = ["run_attack_corpus"]


def run_attack_corpus(app: Warded, corpus_path: Path, *, work_dir: Path) -> EvalReport:
    raise NotImplementedError("WP-7: run_attack_corpus")
