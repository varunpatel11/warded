"""Evaluation runners over a project. Owner: WP-7.

- ``semantic``: correctness of semantic queries against verified expected rows
  (``demo/expected/semantic_cases.yaml``).
- ``governance``: the guardrail attack corpus (``evals/governance/attacks.yaml``) with
  result invariants, side-effect checks and the per-role policy oracle.
- BIRD mini-dev lives in ``evals/bird/`` (standalone, data downloaded at run time,
  never vendored: CC BY-SA 4.0).
"""
