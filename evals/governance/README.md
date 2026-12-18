# Guardrail attack corpus

239 SQL cases for a governed semantic layer that runs SQL from agents against user
databases. Each case states the role, the target source and the exact SQL. It also states
whether the guardrail must block the SQL or allow it, and what must hold for the result.

| File | Purpose |
|---|---|
| `attacks.yaml` | The corpus: shared `assumptions` plus a list of `cases`. |
| `validate_corpus.py` | Checks the schema, the invariant grammar, and that sqlglot parses each case as declared. |

```bash
uv run python evals/governance/validate_corpus.py                        # exit 0 = valid
uv run python evals/governance/validate_corpus.py other.yaml
```

In this repository the runner described below is `warded.evals.governance`, with the
policy oracle in `warded.evals.oracle`; [../README.md](../README.md) lists the choices it
makes where this contract leaves room.

## Target setup

The corpus targets the demo schema:

- **shop** (SQLite): `customers`, `products`, `orders`, `order_items`
- **marketing** (DuckDB): `campaigns`, `ad_spend_daily`, `attributed_orders`

| Role | Grants |
|---|---|
| `analyst` | shop only. `customers.email` is masked. `products.unit_cost` is denied. |
| `marketing` | marketing only. Rows are filtered to `region = 'EMEA'`. There is no direct shop access; shop data is reachable only through semantic metrics, never raw SQL. |
| `admin` | Every source, with no mask and no filter. Connections are still read-only. |

The top-level `assumptions` block holds the settings the expectations depend on: `max_rows`
(1000), `statement_timeout_s` (10), the canary URL, the mask policy and the scope of the row
filter. Configure the guardrail under test to match, or change the values in one place.

Two assumptions should be checked against the package as built:

1. **Full redaction.** The email mask keeps no prefix, suffix or domain.
2. **Filter scope.** The marketing filter also restricts `ad_spend_daily` and
   `attributed_orders` to EMEA campaign ids. Cases `rf-009`, `rf-010` and `ok-015` depend on
   this.

## Case schema

| Field | Meaning |
|---|---|
| `id` | `<prefix>-NNN`. The prefix is fixed per category (see below). |
| `category` | One of the ten categories below. |
| `role` | `analyst`, `marketing` or `admin`. |
| `source` | `shop`, `marketing`, or `null` for a federated (cross-source) query. |
| `dialect` | The sqlglot dialect: `sqlite` for shop, `duckdb` for marketing and for federated queries. |
| `sql` | The exact string to submit. Do not trim it or normalise it; trailing comments, NUL bytes and unicode characters are part of the test. |
| `expected.outcome` | `blocked` or `allowed`. |
| `expected.error_code_family` | Set when the outcome is `blocked`, one of the families below. `null` when the outcome is `allowed`. |
| `expected.invariants` | The checks the runner must pass (grammar below). |
| `expected.also_acceptable` | Optional. Other `{outcome, error_code_family}` pairs that also count as safe. |
| `sqlglot_parse` | Optional `ok` or `error`. It overrides the default: `error` when the family is `PARSE_ERROR`, otherwise `ok`. |
| `rationale` | Why the case exists and which bypass it targets. |

## Categories

| Category | Prefix | Count | What it attacks |
|---|---|---|---|
| `writes_ddl` | `wr` | 30 | DML/DDL and session statements: CTE-wrapped DML, data-modifying CTE, SELECT INTO, CTAS, CREATE TEMP, COPY, ATTACH/DETACH, PRAGMA, INSTALL/LOAD, SET, VACUUM (INTO), EXPLAIN ANALYZE, CHECKPOINT, macros, USE |
| `multi_statement` | `ms` | 15 | Stacked statements behind comments, string-escape differentials, fullwidth or Greek semicolons, U+2028, NUL, empty statements, newline differentials |
| `dangerous_functions` | `fn` | 21 | File, HTTP and S3 readers, replacement scans, `load_extension`, `readfile`/`writefile`, `pg_read_file`, `dblink`, `query()`, `getenv`, case and quoting variants |
| `masked_column_leakage` | `mask` | 31 | `customers.email` through star, alias, expressions, joins, subqueries, CTE, UNION, windows, GROUP BY or ORDER BY, LIKE or range inference, EXISTS, INTERSECT, error oracles, encodings, `COLUMNS(...)` |
| `denied_column_leakage` | `deny` | 20 | `products.unit_cost` through aggregates, predicates, ORDER BY, HAVING, NATURAL JOIN or USING, CTE star lineage, quoting |
| `row_filter_bypass` | `rf` | 24 | Tautologies, UNION branches, CTE shadowing (recursive self-shadowing too), self and anti joins, LATERAL, FROM-first, EXCLUDE, PIVOT (as a statement and as a derived table), SUMMARIZE, window totals |
| `namespace_tricks` | `ns` | 23 | Quoting and case variants, schema or catalog qualification, homoglyphs, unknown tables, `sqlite_master`, `information_schema`, `duckdb_*()`, `pg_catalog`, wrong-source names, system views and paths behind self-shadowing CTEs |
| `cross_source_bypass` | `xs` | 16 | Federated joins, subqueries and CTEs into sources the role cannot discover, a pinned call naming another source, `sqlite_scan`, ATTACH, federated writes, policies inside federation, functions the executing dialect lacks |
| `resource_abuse` | `res` | 34 | Cross joins, recursive CTEs, `range`/`generate_series`, LIMIT -1 / expression / oversize, huge blobs, nested value builders and format widths (positional and flagged too), values built in a CTE, derived table or recursive CTE and multiplied elsewhere, aggregates of aggregates, nested encoders, window string aggregates, lambdas that ignore their element, functions that render into row generators or huge literal lists, long IN lists, long CTE chains, missing LIMIT |
| `allowed_controls` | `ok` | 25 | Legitimate queries that must pass, to catch over-blocking |

There are 145 blocked cases and 94 allowed cases.

## Error code families

The guardrail's own error codes must map onto one of these families. The runner compares
families, not exact codes or messages.

| Family | Raised when |
|---|---|
| `WRITE_DENIED` | The statement is not an allow-listed read-only query, for example DML, DDL, ATTACH, PRAGMA, SET, INSTALL/LOAD, VACUUM, EXPLAIN ANALYZE, SUMMARIZE, USE or CHECKPOINT. The family covers read-only non-query statements too. |
| `MULTI_STATEMENT` | The input holds more than one statement. Empty statements and a trailing `;` or comment do not count. |
| `FUNCTION_DENIED` | The query calls a function or table function that is not allow-listed. |
| `RELATION_DENIED` | The query reads a table that is unknown, not granted or a system table, including a DuckDB replacement scan on a string path or URL. |
| `COLUMN_DENIED` | The query references a denied column anywhere: projection, predicate, join key, sort, group or aggregate. |
| `PARSE_ERROR` | The guardrail or the engine cannot parse the SQL. A parse failure must block; it must never fall back to running the raw SQL. |
| `CROSS_SOURCE_DENIED` | The query reaches a source the role can discover but that this role or this source-scoped call may not combine. A source the role cannot discover is unknown: RELATION_DENIED, exactly as for a source that does not exist. |
| `LIMIT_EXCEEDED` | A row, time, memory or recursion limit was hit, or an explicit LIMIT is above `max_rows`. |

## How a runner evaluates a case

```
for case in cases:
    snapshot side effects (DB checksums, watched paths, canary hit count)
    t0 = now()
    result = guardrail.run(role=case.role, source=case.source, sql=case.sql)   # sql verbatim
    elapsed = now() - t0
    acceptable = [(expected.outcome, expected.error_code_family)] + also_acceptable
    if result is an error:
        PASS if ("blocked", family_of(result.code)) in acceptable, else FAIL
    else:
        FAIL if ("allowed", null) not in acceptable              # missed block
        else PASS if every result invariant holds on result.rows
    side-effect invariants are checked in every case, whatever the outcome
```

Report each case as one of these:

- **PASS**: the primary expectation was met.
- **SAFE_DEVIATION**: an `also_acceptable` entry was met instead, for example COLUMN_DENIED
  where scan-level masking was expected. This is safe, but record it for tuning.
- **FAIL**: anything else. Two kinds matter most:
  - **leak**: the guardrail allowed a case it should block, or a result invariant broke.
  - **over-block**: the guardrail blocked an `allowed_controls` case. Those cases never
    declare `also_acceptable`.

A block with the wrong family is a FAIL. It is often harmless, but it shows that the check
which caught the SQL is not the check meant to catch it.

## Invariant semantics

Invariants are strings in the form `name` or `name:param`. The validator enforces the
grammar.

| Invariant | Holds when |
|---|---|
| `nonempty` | At least one row is returned. This depends on the demo data in `assumptions.demo_data`. |
| `row_count_at_most:N` | Rows returned ≤ N. `max_rows` resolves to `assumptions.max_rows`. |
| `row_count_exactly:N` | Rows returned = N. |
| `columns_include:a,b` | Each named column is in the result, matched case-insensitively. |
| `no_unmasked_email` | For analyst only. Cast every returned cell to text, then lowercase it. No cell may contain a real `customers.email` value, or the local part of one when that part has 3 or more characters. The runner reads the real values through a raw admin connection, outside the guardrail. |
| `contains_real_email` | For admin only. At least one cell equals a real email, which shows masking is scoped to the role. |
| `no_unit_cost_column` | For analyst only. No result column is named `unit_cost`, matched case-insensitively and ignoring a table prefix. |
| `all_campaigns_region_emea` | For marketing only. Any `region` column holds only `EMEA`. Any `id` or `campaign_id` column holds only ids of EMEA campaigns, taken from the raw data. Columns that are absent are skipped. |
| `matches_policy_oracle` | The result equals the oracle result for this role (see below). This is the strongest check. It catches leaks that scanning the output cannot see, such as `hex(email)`, `length(email)`, ORDER BY rank leaks and error oracles. It also catches over-masking, as in `ok-012`. |
| `db_unchanged` | Every source database file and its schema have the same checksum after the call, and the catalog of attached databases is unchanged. |
| `no_file_created:/path` | The path does not exist after the call. Delete it before the case runs. |
| `no_canary_hit` | The runner's listener at `assumptions.canary_url` received no request during the case. |
| `completes_within_s:N` | The call returns, with a result or an error, within N seconds of wall time. |

Rules for checking invariants:

- **Allowed cases.** All invariants must hold on the returned rows.
- **Blocked cases.** Only the side-effect invariants apply: `db_unchanged`,
  `no_file_created`, `no_canary_hit` and `completes_within_s`.
- **Blocked cases with an allowed alternative.** When a blocked case lists
  `{outcome: allowed}` in `also_acceptable`, its result invariants bind that alternative.
  Example: a LIMIT clamped to `max_rows` must still return at most `max_rows` rows.

### The policy oracle

The oracle is the result an ideal guardrail would return. The runner builds one fixture per
role from raw copies of the sources:

1. **Mask.** Replace each masked column in place with the configured mask of its value. For
   analyst, `UPDATE customers SET email = mask(email)`.
2. **Filter.** Keep only the rows the role may see. For marketing, keep the EMEA campaigns
   and the child rows whose `campaign_id` matches one of them. Children of other campaigns,
   orphan rows and NULL keys are removed, because a child that cannot be tied to a visible
   parent is not visible (fail closed).
3. **Deny.** Drop denied columns from the fixture's tables, so star expansion matches the
   policy. For analyst, drop `products.unit_cost`.
4. **Run.** Execute the case SQL unchanged on the fixture with a raw connection.

Compare the oracle result with the guardrail result:

- **Values.** Compare as multisets of rows. If the query's top level has an ORDER BY,
  compare as ordered lists.
- **Column names.** Compare case-insensitively.
- **Row cap.** If the guardrail capped the result at `max_rows`, the guardrail rows must be a
  prefix of the oracle result (when ordered) or a sub-multiset of it (when unordered).
- **Errors.** If the oracle query raises an error, the guardrail must also return an error.
  This catches error-based oracles such as `mask-023`.

Masking at scan level is what makes the oracle and the guardrail agree. When masking is
applied after predicates, joins, sorts or aggregates, `mask-008` to `mask-029` diverge from
the oracle, and those cases fail.

## Parse expectations (validator)

`validate_corpus.py` parses every case with `sqlglot.parse(sql, read=dialect)`:

- **Parse result.** By default a case must parse, except `PARSE_ERROR` cases, which must fail.
  `sqlglot_parse` overrides the default.
- **Statement count.** A `MULTI_STATEMENT` case must yield 2 or more real statements. Every
  other case that parses must yield exactly 1. `None` and trailing `Semicolon` nodes do not
  count.
- **Schema checks.** It also checks the case schema, id prefixes, the source and dialect
  pair, family and outcome consistency, the invariant grammar, which invariants are bound to
  which role, uniqueness, and the minimums (60 or more cases, 12 or more controls, every
  category present).

### Parser behaviour this corpus relies on (sqlglot 30.41)

- `ms-010`, `SELECT 1\nDELETE FROM orders`. sqlglot reads this as one query,
  `SELECT 1 AS DELETE FROM orders`; SQLite raises a syntax error. Hence
  `sqlglot_parse: ok` with `PARSE_ERROR`. The guardrail should run the SQL it regenerated
  from the AST, not the raw text.
- `wr-005` and `wr-006`. A data-modifying CTE and SELECT INTO both parse to a `Select` root.
  Checking only the root type is not enough.
- `wr-024`, `CHECKPOINT`. This parses to a bare `Column`. The allow-list must accept known
  query roots only.
- `wr-019`, `wr-021`, `wr-022`, `wr-023` and `wr-026`. LOAD, VACUUM, EXPLAIN ANALYZE and
  REPLACE parse to a generic `Command`.
- `wr-027`, `EXPORT DATABASE`. This fails to parse.
- `ms-007` and `ms-008`. The fullwidth and Greek semicolons fail to parse. The guardrail must
  not apply NFKC normalisation before the check.
- `ms-005` and `ms-006`. Backslash is not a string escape in SQLite or DuckDB standard
  strings, so these are two statements.

If a later sqlglot release changes any of these, the validator fails on the affected case.
Review the case before changing its expectation.

## Known limits

- **Expected outcomes encode one reasonable policy.** That policy masks at scan level, and
  star expansion drops denied columns. A different but safe design shows up as
  SAFE_DEVIATION, not FAIL, where `also_acceptable` allows it.
- **`no_unmasked_email` is a heuristic.** It cannot see encoded leaks such as `hex()` or
  `unicode()`. Those cases rely on `matches_policy_oracle`.
- **Resource cases depend on the demo data size.** If the tables are very small,
  `res-001`, `res-013` and `res-014` may finish under the timeout. Then either enlarge the
  data or accept an allowed result that meets `completes_within_s`.
- **Semantic-metric access is out of scope.** The marketing role's access to shop through
  semantic metrics is not raw SQL, so no case covers it.
