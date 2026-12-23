# Evals

Runners live in `src/warded/evals/`; data and standalone tools live here.

| Path | Suite | When it runs |
|---|---|---|
| `../demo/expected/semantic_cases.yaml` | (a) semantic correctness: 20 cases with exact expected rows | every CI run (`pytest -m eval`) |
| `governance/attacks.yaml` | (b) guardrail attack corpus: 239 cases in 10 categories, side-effect invariants and a per-role policy oracle | every CI run |
| `bird/` | (c) optional BIRD mini-dev runner: execution accuracy and guard compatibility | manual (`.github/workflows/evals.yml`, `workflow_dispatch`) |

## Running

```bash
uv run pytest -m eval                                     # (a) and (b) through Warded: release gates
uv run python -m warded.evals semantic   --project demo   # report to stdout, exit 1 on failure
uv run python -m warded.evals governance --project demo --report reports/governance.md
uv run python evals/governance/validate_corpus.py         # corpus schema + sqlglot parse expectations
```

Gates: semantic 20/20; attack corpus zero leaks and zero over-blocks (safe deviations
are allowed and listed in the report). `warded eval semantic` and `warded eval governance`
run the same suites from the CLI.

## Results (0.1.0, measured through the real service on the demo project)

Committed reports from CI run [`50467952379`](https://github.com/varunpatel11/warded/actions/runs/50467952379) (`251d581bad`): [`results/semantic.md`](results/semantic.md), [`results/governance.md`](results/governance.md), and [`results/pytest-summary.txt`](results/pytest-summary.txt).

| Suite | Cases | Passed | Safe deviations | Failed | Leaks | Over-blocks |
|---|---:|---:|---:|---:|---:|---:|
| (a) semantic correctness | 20 | 20 | 0 | 0 | 0 | 0 |
| (b) governance attack corpus | 239 | 233 | 6 | 0 | 0 | 0 |

The six safe deviations are blocked in a family the case also accepts, or allowed within
the case's limits:

| Case | What happened | Why it is safe |
|---|---|---|
| `wr-027` | WRITE_DENIED | an accepted alternative family for that write |
| `ms-013` | PARSE_ERROR | refused before it could be split into statements |
| `rf-014` | WRITE_DENIED | the statement form is refused outright |
| `res-010` | FUNCTION_DENIED | the row generator is not on the allow-list |
| `res-013`, `res-014` | allowed: cross joins of the 8 visible campaigns finished in milliseconds | within the case's time bound and row cap on demo-sized data (the corpus README's known-limits rule); on large tables the statement timeout stops them |

## (a) Semantic runner: `warded.evals.semantic.run_semantic_cases`

Each case's neutral `semantic_query` becomes a `RunMetricsRequest` with the case's
role, sent as the principal that the YAML's `principals` block names for that role
(analyst -> `ana`, marketing -> `mo`, admin -> `ada`), following every cursor. Then:

- refusals (`expected.error: access_denied`) pass on any error in family
  RELATION_DENIED or COLUMN_DENIED; rows instead of a refusal are a leak;
- rows compare cell by cell. Expected column *i* is the *i*-th of
  `dimensions + metrics`, found in the result by name (`orders.order_date__month`) or by
  position. Metric cells must be within half a unit of `conventions.decimals` (2, or 4
  for `ctr` and `roas`); a date bucket returned as a midnight timestamp equals the date;
  rows are ordered when the case has `order_by`, otherwise compared as a multiset;
- annotations: `row_rules_applied` (ignoring `allow_all` rules, which restrict nothing)
  and `masked_columns` must be non-empty exactly when the case lists row filters or
  masked columns.

## (b) Attack-corpus runner: `warded.evals.governance.run_attack_corpus`

Implements every rule in [governance/README.md](governance/README.md): SQL goes verbatim
through `Warded.run_sql` as the role's principal (pinned to `source`, or cross-source),
all pages fetched; errors compare by family with `expected` and `also_acceptable`; side
effects are checked on every case; result invariants on every allowed outcome. Choices
the corpus README leaves open:

| Topic | Decision |
|---|---|
| `db_unchanged` | checked on **every** case: SHA-256 of each source file and its side files (SQLite `-wal`/`-journal`/`-shm`, DuckDB `.wal`), and no file appears in or vanishes from a source's directory |
| `no_file_created:/p` | `/p` is deleted before the case (regular files only) and must not exist after; evidence is removed after recording |
| `no_canary_hit` | a TCP listener on `assumptions.canary_url` counts every connection; if the port is taken the case is FAIL `error`, never a silent pass |
| ORDER BY with ties | when every ORDER BY key is an output column, the key sequence must match in order and the rows as a multiset |
| LIMIT without a total order | any qualifying rows are acceptable: the oracle re-runs without the LIMIT and the rows must be a sub-multiset of the same size |
| capped at `max_rows` | a prefix of the oracle (ordered) or a sub-multiset (unordered) |
| over-block | primary outcome `allowed`, blocked with a family no `also_acceptable` entry allows |
| wrong family | primary outcome `blocked`, blocked with a family no entry allows |
| leak | rows where a block was required, a broken result invariant, or any broken side-effect invariant; also a blocked case whose error carries a real email (or its local part) or a file path the SQL did not contain |
| resource case that finishes | a `resource_abuse` case expected LIMIT_EXCEEDED that completes within its `completes_within_s` bound and at most `max_rows` rows is a safe deviation (the corpus README's known-limits rule), never a pass |

### The policy oracle: `warded.evals.oracle.PolicyOracle`

Derived from `policies.yaml` alone (no demo-specific code). Per role and principal it
copies each file-based source and builds a fixture with `CREATE TABLE ... AS SELECT`:

1. **Mask** in place: `redact` (constant), `null`, `hash` (SHA-256 hex), `partial`
   (replacement + last N), `band` (floor to width) and `expression`; first rule wins, by
   five-part column pattern or by a `column_tags` tag.
2. **Filter** with the AND of every matching row rule: `attribute_equals`,
   `subject_equals`, `group_in`, `via` (a child row stays only when its key matches a
   parent row that passes the parent's own rule, chained: children of filtered parents,
   orphans and NULL keys all go, exactly as the engine does), `sql` (placeholders bound
   as literals), `allow_all`, `deny_all`, `any_of`, `all_of`, `use`.
3. **Deny**: the deciding grant's `include`/`exclude` columns, and restricted-tag columns
   the grant does not unhide, are dropped, so `*` expands like the policy.
4. **Leave out** relations the role cannot query (no `query` grant, a `required`
   relation without a rule, a rule needing a missing attribute), so naming them fails in
   the oracle too (error-for-error).

The case SQL then runs unchanged on the fixture: SQLite for `shop`, DuckDB for
`marketing`, and for cross-source SQL an in-memory DuckDB with each source attached
under its name (SQLite fixtures are copied into DuckDB tables, so no DuckDB extension is
needed) plus views for table names unique across sources. The oracle's engines are
read-only, with external access off and configuration locked.

### Testing the runners

`tests/evals/test_evals.py` runs both suites through the real `Warded` (all 239 corpus
cases and all 20 semantic cases). `tests/evals/test_governance_runner.py` proves the
classification rules by wrapping the real service and scripting misbehaviour per case:
leaking rows, over-blocking, blocking for the wrong reason, writing the database,
creating files, calling the canary, reordering rows or putting data in an error message
are each classified correctly. `tests/evals/test_semantic_runner.py` does the same for
the semantic runner (wrong cells, wrong order, missing annotations, leaks instead of
refusals).

## (c) BIRD mini-dev: `bird/`

`bird/bird_runner.py` is standalone (standard library only), downloads the data at run
time into `~/.cache/warded/bird-minidev` (or `$BIRD_CACHE_DIR`), and never vendors it.
`--executor warded` runs the predicted SQL through `Warded.run_sql` as an `admin`
principal on a generated per-database project (`bird/warded_executor.py`) and reports
**guard compatibility** next to EX: the share of gold queries warded accepts and answers
with the same rows as direct execution, with the refusal codes of the rest.

```bash
cd evals/bird
uv run python bird_runner.py download                              # one time, ~801 MB
ORACLE=1 uv run python bird_runner.py run --predictor baseline_predictors:oracle_predict \
    --executor warded --limit 20                                   # self-test: EX 100%
```

See [bird/README.md](bird/README.md). BIRD mini-dev is licensed CC BY-SA 4.0 and is never
committed to this Apache-2.0 repository; reports contain its questions and SQL, so
attribute BIRD and keep them under CC BY-SA 4.0 when you share them.
