# Evals

Owner: WP-7. Runners live in `src/warded/evals/`; data and standalone tools live here.

| Path | Suite | When it runs |
|---|---|---|
| `../demo/expected/semantic_cases.yaml` | (a) semantic correctness: 20 cases with exact expected rows | every CI run (`pytest -m eval`) |
| `governance/attacks.yaml` | (b) guardrail attack corpus: 210 cases in 10 categories, side-effect invariants and a per-role policy oracle | every CI run |
| `bird/` | (c) optional BIRD mini-dev runner: execution accuracy and guard compatibility | manual (`workflow_dispatch`) |

The corpus, its validator and the BIRD runner are moved in from staging at the start of
the build (docs/BUILD-PLAN.md section 1).

BIRD mini-dev is licensed CC BY-SA 4.0. It is downloaded at run time into
`~/.cache/warded/bird-minidev` and never committed to this Apache-2.0 repository.
