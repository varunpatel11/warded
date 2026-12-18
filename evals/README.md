# Evals

Owner: WP-7. Runners live in `src/warded/evals/`; data and standalone tools live here.

| Path | Suite | When it runs |
|---|---|---|
| `../demo/expected/semantic_cases.yaml` | (a) semantic correctness: 20 cases with exact expected rows | every CI run (`pytest -m eval`) |
| `governance/attacks.yaml` | (b) guardrail attack corpus: 210 cases in 10 categories, side-effect invariants and a per-role policy oracle | every CI run |
| `bird/` | (c) optional BIRD mini-dev runner: execution accuracy and guard compatibility | manual (`.github/workflows/evals.yml`, `workflow_dispatch`) |

## Running

```bash
uv run pytest -m eval                                     # (a) and (b) through Warded: release gates
uv run python -m warded.evals semantic   --project demo   # report to stdout, exit 1 on failure
uv run python -m warded.evals governance --project demo --report reports/governance.md
uv run python evals/governance/validate_corpus.py         # corpus schema + sqlglot parse expectations
```

Gates: semantic 20/20; attack corpus zero leaks and zero over-blocks (safe deviations
are allowed and listed in the report).

## (a) Semantic runner: `warded.evals.semantic.run_semantic_cases`

Each case's neutral `semantic_query` becomes a `QuerySemanticRequest` with the case's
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
through `Warded.query_sql` as the role's principal (pinned to `source`, or cross-source),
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
| leak | rows where a block was required, a broken result invariant, or any broken side-effect invariant |

### The policy oracle: `warded.evals.oracle.PolicyOracle`

Derived from `policies.yaml` alone (no demo-specific code). Per role and principal it
copies each file-based source and builds a fixture with `CREATE TABLE ... AS SELECT`:

1. **Mask** in place: `redact` (constant), `null`, `hash` (SHA-256 hex), `partial`
   (replacement + last N), `band` (floor to width) and `expression`; first rule wins, by
   five-part column pattern or by a `column_tags` tag.
2. **Filter** with the AND of every matching row rule: `attribute_equals`,
   `subject_equals`, `group_in`, `via` (rows whose key is in the parent's raw rows that
   pass the parent's own rule, chained), `sql` (placeholders bound as literals),
   `allow_all`, `deny_all`, `any_of`, `all_of`, `use`.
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

### Testing the runners before `Warded` exists

`tests/evals/test_governance_runner.py` drives the runner with fake guardrails: a
perfect one (blocks what the corpus blocks, answers from its own oracle) passes all 210
cases, which also proves the oracle runs every allowed case; scripted ones that leak,
over-block, block for the wrong reason, write the database, create files, call the
canary or reorder rows are classified correctly. `tests/evals/test_semantic_runner.py`
does the same for the semantic runner. `tests/evals/test_evals.py` runs both suites
through the real `Warded` at integration.

## (c) BIRD mini-dev: `bird/`

`bird/bird_runner.py` is standalone (standard library only), downloads the data at run
time into `~/.cache/warded/bird-minidev` (or `$BIRD_CACHE_DIR`), and never vendors it.
`--executor warded` runs the predicted SQL through `Warded.query_sql` as an `admin`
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
