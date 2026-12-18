# WP-7 handoff: evals and demo

Branch `wp-7`. Scope: `src/warded/evals/**`, `evals/**`, `demo/{generate,verify,build_expected}.py`,
`demo/expected/**`, `demo/README.md`, `tests/evals/**`, `.github/workflows/evals.yml`.
No frozen contract and no file outside WP-7's ownership was changed.

## Built

| Module | Public names | What |
|---|---|---|
| `warded.evals.semantic` | `run_semantic_cases`, `compare_rows`, `DENIED_FAMILIES` | 20-case semantic suite through `Warded.query_semantic`, all pages, refusals by family, rounding from `conventions.decimals`, ordered/multiset rows, row-rule and mask annotations |
| `warded.evals.governance` | `run_attack_corpus`, `load_corpus`, `AttackCase`, `CanaryListener` | every rule of `evals/governance/README.md`: family comparison (PASS / SAFE_DEVIATION / FAIL leak, over_block, wrong_family), `db_unchanged` checksums on every case, `no_file_created`, a local TCP canary for `no_canary_hit`, `completes_within_s`, all result invariants, the oracle comparison (multiset / ordered with ties / prefix when capped / free LIMIT / error-for-error) |
| `warded.evals.oracle` | `PolicyOracle`, `OracleRun`, `RoleFixture`, `SourceFile` | per-role fixtures derived from `policies.yaml` only: masks in place (all six kinds), rows filtered by every row-rule primitive (`via` chains on raw parents), denied and restricted columns dropped, unqueryable relations left out; SQLite, DuckDB and cross-source (DuckDB, no extension) execution, read-only and locked |
| `warded.evals.report` | `EvalReport.to_markdown`, `build_report` | totals table plus failures, safe deviations and skips |
| `warded.evals.__main__` | `python -m warded.evals semantic\|governance` | CLI with markdown/JSON reports; exit 1 when the gate fails |
| `warded.evals._common` | role -> principal mapping, local credentials, cursor paging, value normalisation | shared by both runners |
| `evals/bird/warded_executor.py` | `WardedExecutor`, `write_project`, `source_name` | `bird_runner.py run --executor warded`: predictions through `query_sql` as admin on a generated per-database project, plus **guard compatibility** (gold SQL accepted and equal to direct execution) next to EX |

### Assets moved in from `~/personal/_staging/` (copied; staging untouched)

| Staging | Repo | Changes |
|---|---|---|
| `demo/generate.py`, `verify.py`, `build_expected.py` | `demo/` | lint only (`zip(strict=)`, `round`); data is identical (row hash checked before/after) |
| `demo/expected/semantic_cases.yaml` | `demo/expected/` | **c06 regenerated for full redaction** (`'***'`, no prefix or domain); new `conventions.decimals` and `principals` (analyst -> ana, marketing -> mo, admin -> ada); only c06 rows changed; `verify.py`: 20/20 |
| `demo/README.md` | merged into `demo/README.md` | data dictionary kept; persona walkthrough (ana, mo, ada, gus), MCP stdio/HTTP client config, eval commands added |
| `attacks/attacks.yaml`, `validate_corpus.py`, `README.md` | `evals/governance/` | validator lint only; corpus unchanged and still valid |
| `evals_bird/bird_runner.py`, `baseline_predictors.py`, `README.md` | `evals/bird/` | cache project default `warded` (`~/.cache/warded/bird-minidev`); `Executor` hook, `--executor warded`, guard-compatibility summary |
| `evals_bird/tests/test_runner.py` | `tests/evals/bird/test_bird_runner.py` | imports via `tests/evals/bird/conftest.py`; lint fixes; +1 test |

Decision: the demo databases are **generated, not committed** (already gitignored). The
`demo_data` fixture builds them on first use (about a second), so CI and a fresh clone
need no step. Rebuilding expected rows (`build_expected.py`) or running the full
`verify.py` downloads DuckDB's `sqlite` extension once (cross-source cases c18, c19);
warded's tests never need it (`tests/evals/test_assets.py` checks the 16 single-source
cases offline).

`.github/workflows/evals.yml`: BIRD only, `workflow_dispatch` (predictor, executor,
limit, question set), cached verified download, report as artifact and job summary.

## Tests

- Pending markers: none removed. Both tests in `tests/evals/test_evals.py` stay
  `pending("WP-7")`: they build the real `Warded.from_project` (WP-6), which still raises
  `NotImplementedError`, so they xfail at fixture setup. Remove the module-level marker
  at integration; they then run both suites through the real service.
- New (all green, no network): `tests/evals/test_semantic_runner.py`,
  `test_governance_runner.py`, `test_oracle.py`, `test_assets.py`,
  `bird/test_warded_executor.py`; `bird/test_bird_runner.py` (17 staging tests + 1).
  Highlight: a perfect fake guardrail (blocks what the corpus blocks, answers from its own
  oracle) passes all 210 cases (208 PASS, 2 SAFE_DEVIATION by design of the fake), which
  also proves the oracle runs every allowed case on the demo data; scripted fakes prove
  leaks, over-blocks, wrong families, DB writes, created files, canary hits, slow calls,
  tie order and free LIMITs are classified correctly.
- Gates on the final commit: `ruff check` and `ruff format --check` clean, `mypy` (strict)
  no issues in 65 files, `pytest -q`: **116 passed, 2 skipped, 117 xfailed**.

## Deferred

- `warded eval semantic|governance` in `src/warded/surfaces/cli.py` still raises
  `NotImplementedError("WP-7: ...")`. That file is WP-6's, so WP-7 did not touch it. The
  body is three lines per command: build `Warded`, call `run_semantic_cases(app, cases)`
  or `run_attack_corpus(app, corpus, work_dir=<tempdir>)`, print `report.to_markdown()`,
  exit 1 on `failed` (semantic) or `leaks`/`over_blocks` (governance). The architecture
  test already allows surfaces to import `warded.evals`. `python -m warded.evals` does
  the same today.
- The demo walkthrough states the expected facts per step; paste real output tables at
  integration (BUILD-PLAN 12.6).

## Contract change requests

None to frozen files. One ownership note for the integrator: the two `eval` CLI stubs
above are labelled WP-7 but live in WP-6's `surfaces/cli.py`; whoever owns that file at
integration wires them (no signature change).

## Risks and notes for other packages

- **WP-6**: the runners call `Warded.query_semantic` / `query_sql` directly with
  `Credentials(surface=PYTHON, local_subject=<subject>)` (as `test_service_e2e.py` does)
  and rely on `Warded.config`; `allow_local` must be honoured for `Surface.PYTHON`. The
  BIRD executor calls `Warded.from_project(<directory>, environ={})` on a generated
  project with `audit.sink: none` and `federation.enabled: false`.
- **WP-4 / WP-5 (annotations)**: the semantic runner ignores `allow_all` rule names in
  `row_rules_applied`; any other listed rule counts as filtering. `masked_columns` must be
  non-empty for c06 (`customers.email`) and empty for c07.
- **WP-4 (masks)**: the oracle implements `partial` as replacement + last N characters,
  `hash` as hex SHA-256 of the value as text, `band` as `floor(v / width) * width`, and
  masks a NULL like any value (`redact` gives the constant). Only `redact` is used by the
  demo; if WP-4 differs on the others, align `warded.evals.oracle._mask_sql`.
- **WP-5 (shaping)**: values compare in JSON form: timestamps as ISO-8601 (a space or
  `T` separator both accepted), binary as `base64:<data>`, decimals as numbers (compared
  at 9 significant digits). Output column names are compared case-insensitively with the
  oracle's only where the oracle's name is a plain identifier, so keep written names
  (`SELECT "EMAIL"` may come back as `EMAIL` or `email`).
- **WP-1**: the runner never opens the live demo files; it copies them first, so there is
  no DuckDB same-file/different-config clash with the connectors in one process. It
  hashes every source file (and side files) before and after each case.
- **WP-2**: `validate_corpus.py` confirms the sqlglot 30.41 parse expectations the corpus
  relies on (ms-010, wr-005/006, wr-024, fullwidth semicolons) still hold. The canary
  listener binds `127.0.0.1:8765` (corpus `assumptions.canary_url`); if that port is busy
  the three canary cases report FAIL `error`, never a pass.
- **Resource cases** `res-001/013/014` depend on the timeout firing on demo-sized data;
  `completes_within_s` is measured around the whole paged call.
- **Commit trailer**: commits carry `Co-Authored-By: Claude Opus 5.5` as the WP-7 brief
  required. The workspace memory rule says commits to personal `varunpatel11/*` repos
  carry no Claude trailer; strip it before pushing if that rule applies to `warded`.
