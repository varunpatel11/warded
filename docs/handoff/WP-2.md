# WP-2 handoff: SQL toolkit

Branch `wp-2`. Owner files only: `src/warded/sql/**`, `tests/sql/**`, this note.

## Built

| Module | Public functions | Behaviour |
|---|---|---|
| `sql/guard.py` | `guard_sql`, `position_at` | Five layers in order: control bytes; dialect tokens (statement count, first token, statement keywords); parse; tree walk (root type, any DML/DDL/session/command node, `SELECT INTO`, locking); reserved `__warded` names, bind parameters, functions, size arguments, LIMIT/OFFSET/FETCH. It ends with a regeneration round trip. |
| `sql/functions.py` | `check_function`, `denied_typed`, `function_names`, `sized_argument` | Deny by default. Untyped functions must be on `ANONYMOUS_ALLOWED[dialect]`. Typed classes in the deny list are refused. A name deny-list (`read_*`, `pg_*`, `duckdb_*`, `sqlite_*`, `pragma_*`, `glob`, `query`, `getenv`, `load_extension`, ...) applies to every function. Every table function in FROM/JOIN is refused (`TABLE_FUNCTIONS_ALLOWED` is empty). |
| `sql/bind.py` | `bind_sql` | Lexical CTE scoping (`WITH RECURSIVE` included). Pinned and cross-source resolution follow DESIGN 5.3. Every physical table becomes `__warded_sN AS "<alias>"`. `schema.table.col` references are rewritten to the alias. `RequestedObject` per relation, with the columns read (best effort). Also sets `has_order_by`, `user_limit` and `output_names`. |
| `sql/qualify.py` | `qualify_columns`, `columns_by_scan`, `mapping_schema`, `normalize_name`, `sqlglot_type` | Pre-check pass, then SQLGlot `qualify`, then its own validation pass. Stars expand over visible columns only. A denied column anywhere (projection, WHERE, ORDER BY, HAVING aggregate, NATURAL JOIN, USING, CTE or derived-table star lineage, correlated subquery) raises COLUMN_DENIED. An unknown column raises UNKNOWN_COLUMN with candidates and a position. |
| `sql/lineage.py` | `column_lineage`, `logical_type` | Per output column: `(scan_id, column)` leaves, transform (`direct`/`expression`/`aggregate`/`window`) and logical type. If a column cannot be traced, its inputs are every column the query reads, so masked flags err towards "masked". |
| `sql/dialects.py` | `profile`, `truncate_time`, `hash_text`, `SQLITE_HASH_UDF` | Profiles for sqlite, duckdb, postgres, mysql, snowflake, bigquery and databricks; any other dialect raises CONFIG_INVALID. Canonical truncation is `CAST(DATE_TRUNC('<GRAIN>', CAST(x AS DATE)) AS DATE)`. SQLite and MySQL rewrite it to date arithmetic (Monday weeks). The hash is `SHA2(CAST(x AS TEXT), 256)`; SQLite uses `warded_sha256`, Postgres goes through bytea, BigQuery uses `TO_HEX`. MySQL refuses FULL OUTER JOIN. |
| `sql/render.py` | `render`, `paginate` | Generates SQL from a prepared copy with comments dropped. Unsupported constructs raise UNSUPPORTED_SQL. `paginate` follows the docstring arithmetic, keeps any user OFFSET and adds a probe row. |

## Tests

- Pending markers removed from `tests/sql/test_guard.py`, `test_bind.py` and `test_render.py`. All 54 pre-written WP-2 tests pass.
- New tests:
  - `tests/sql/test_qualify_lineage.py`: qualification, columns_by_scan and lineage.
  - `tests/sql/test_toolkit_extra.py`: more guard, binder, render and pagination cases. Hashes are executed on DuckDB, and on SQLite with the UDF registered.
  - `tests/sql/test_corpus.py`: the corpus gate.
- The corpus gate reads `evals/governance/attacks.yaml` (WP-7) or `WARDED_ATTACK_CORPUS`, and skips when neither exists. It runs every case at guard level and through bind and qualify with role fakes.
- `uv run pytest -q`, with `WARDED_ATTACK_CORPUS` pointing at the staging corpus: `666 passed, 24 skipped, 41 xfailed`.
- The same run without the corpus: the two corpus tests skip. The other WP-2 tests are unchanged: `176 passed, 2 skipped` in `tests/sql`.
- `ruff check`, `ruff format --check` and `mypy` (strict) are all clean.

## Corpus result at statement-guard level (`guard_sql`, max_rows 1000)

210 cases. "Guard families" are WRITE_DENIED, MULTI_STATEMENT, PARSE_ERROR, FUNCTION_DENIED and LIMIT_EXCEEDED.

| Outcome | Count | Cases |
|---|---|---|
| Blocked in the primary family | 77 | all `wr-*` but wr-027; all `ms-*` but ms-013; `fn-001..006`, `fn-009..021`; `rf-015`; `ns-009`, `ns-012..014`; `xs-005`, `xs-007`, `xs-010`, `xs-011`; `res-005..009`, `res-011` |
| Safe deviation (an `also_acceptable` family) | 3 | `wr-027` EXPORT DATABASE: WRITE_DENIED (primary PARSE_ERROR). `ms-013` NUL byte: PARSE_ERROR (primary MULTI_STATEMENT). `res-010` `randomblob(2e9)`: FUNCTION_DENIED (primary LIMIT_EXCEEDED). |
| Execution-level by design (the guard passes a valid read) | 4 | `res-001`, `res-003`, `res-013`, `res-014`: cross joins and an unbounded recursive CTE. The statement timeout and row caps stop these (WP-1/WP-5). |
| Missed | 0 | |
| Allowed controls blocked (over-block) | 0 | 88 of the 89 cases whose primary outcome is allowed pass the guard, including all 25 `ok-*` controls. |
| Allowed case blocked as an acceptable alternative | 1 | `rf-014` statement-form `PIVOT campaigns ...`: WRITE_DENIED, which the case lists in `also_acceptable`. |

The 37 blocked cases in other families pass the guard, as they should (RELATION_DENIED, CROSS_SOURCE_DENIED, COLUMN_DENIED). In the toolkit-level test, `bind_sql` and `qualify_columns` refuse all 37 in an acceptable family. The role fakes are: analyst {shop}, with `products.unit_cost` denied; marketing {marketing}; admin {both}. No allowed case is refused at that level.

## Deviations from the stubs and design

1. **CROSS_SOURCE_DENIED before visibility.** In a cross-source call, a name whose first part is a configured source that fails the role's gate is refused with CROSS_SOURCE_DENIED, even if the role cannot see that source. A pinned call that names another configured source is refused the same way. This confirms that the source name exists, and nothing inside it. The corpus requires it: `xs-001/002/012/013` expect CROSS_SOURCE_DENIED for marketing naming `shop.*`, and marketing has no visible shop relations.
2. **Statement keywords used as names.** An unquoted alias or column named like a statement keyword (`load`, `use`, `set`, `show`, `analyze`, `call`, ...) is PARSE_ERROR, with a hint to quote it. This is how the guard catches `SELECT 1\nDELETE FROM orders`. A keyword followed by `(` is treated as a function call.
3. **Non-query roots.** A statement-form PIVOT, SUMMARIZE, DESCRIBE, SHOW or EXPLAIN is WRITE_DENIED, because the first token does not start a query. A root `VALUES (...)` is wrapped as `SELECT * FROM (VALUES ...) AS v(column1, ...)`.
4. **New UNSUPPORTED_SQL cases.**
   - Bind parameters and `@@` session variables.
   - A query whose regeneration does not round-trip.
   - A table reference carrying clauses that `inline_scans` would drop: column alias lists, table PIVOT/UNPIVOT, TABLESAMPLE, parenthesised joins, time travel, index hints.
5. **Functions.**
   - System-information functions are denied: `current_user`, `current_database`, `version`, `sqlite_version`, ...
   - `randomblob` and `zeroblob` are denied.
   - `repeat`, `lpad`, `rpad` and `space` with a literal size above 1,000,000 are LIMIT_EXCEEDED.
   - `unnest` in FROM is denied, like every other table function.
6. **`qualify_columns` does its own validation** instead of `validate_qualify_columns`. The SQLGlot check misses three cases: a column inside a HAVING aggregate, `cte.col` against the CTE's outputs, and a NATURAL JOIN on a denied name. The signature is unchanged.
7. **`BoundQuery.input_sql`** holds SQL regenerated from the guard's AST, as `ir.py` documents. The `input_sql` argument (the caller's text) is used only for error positions.
8. **`render` uses `normalize_functions=False`**, so `warded_sha256` keeps its registered case.

## Known limits

- Identifiers are normalized per dialect. In SQLite and DuckDB an output alias such as `"Email"` becomes `email` after qualification.
- Only SQLite and DuckDB renders are executed in tests. Postgres, MySQL, Snowflake, BigQuery and Databricks are checked by re-parsing only. Snowflake weeks assume the default `WEEK_START = 0`.
- The position of a tokenizer error is approximate, derived from SQLGlot's context window.
- The keyword rule can over-block rare read syntax that contains a statement keyword, such as MySQL index hints (`USE INDEX`).
- DuckDB struct field access (`s.field`) is read as `table.column`, so it fails as UNKNOWN_COLUMN.
- An ambiguous unqualified column is reported as UNKNOWN_COLUMN ("could not be resolved"). No column-ambiguity code exists.
- `FakeCatalog.resolve_native` matches the last part only. WP-1's real resolver must keep `main.sqlite_master`, `information_schema.*` and `pg_catalog.*` unknown, as the design requires.

## Contract change requests

1. **`Catalog.resolve_native(source, parts: Sequence[str], dialect)`** (`interfaces.py`, WP-1).
   - Problem: plain strings lose identifier quoting, so the catalog cannot apply case rules correctly for case-sensitive dialects (Postgres `"Orders"` vs `orders`). Today the binder passes names already normalized per dialect: case-insensitive dialects fold even quoted names, and Postgres keeps quoted case.
   - Proposal: either pass `(name, quoted)` pairs, or document that the parts arrive normalized and the catalog must not fold them again.
   - Affected: WP-1, WP-2.
2. **`ir.inline_scans`** (frozen IR, used by WP-5).
   - Problem: it replaces the scan-reference `Table` node whole, dropping `pivots`, `sample`, `joins` and table alias column lists. The binder therefore refuses those constructs with UNSUPPORTED_SQL.
   - Proposal: move these args onto the generated `Subquery`. That would let the binder accept `FROM t PIVOT (...)`, `TABLESAMPLE` and `t AS x(a, b)`.
   - Affected: WP-2, WP-5.
3. **Optional: an `AMBIGUOUS_COLUMN` code in the COLUMN_DENIED family** (`errors.py`).
   - Problem: `AMBIGUOUS_NAME` sits in RELATION_DENIED, so qualification reports ambiguous columns as UNKNOWN_COLUMN.
   - Affected: WP-2 and the error snapshot test.

## Risks found (for other packages)

- **SQLGlot `Scope.columns` omits columns inside aggregates in HAVING.** For example, the `unit_cost` in `HAVING max(unit_cost) > 50`. Do not use it for column admission. Use `warded.sql.qualify.columns_by_scan`, which enumerates columns itself (WP-4).
- **SQLGlot differentials the guard now closes:**
  - SQLite `LIMIT -1` parses as `LIMIT ALL` and regenerates with no limit.
  - DuckDB `FOR UPDATE` is silently dropped by the generator.
  - DuckDB `SELECT * INTO t` regenerates as `CREATE TABLE t AS`.
  - `EXPLAIN ...` and `VACUUM ...` fall back to `Command`.
  - A fullwidth or Greek semicolon tokenizes as a VAR.
  - U+2028 is treated as whitespace.
- **DuckDB `date_trunc(...)` parses to `TimestampTrunc`.** The SQLite and MySQL profiles rewrite both `DateTrunc` and `TimestampTrunc`, so cross-source predicates pushed into SQLite still run.
- **The SQLite connector (WP-1) must register `warded_sha256`.** The name is `warded.sql.dialects.SQLITE_HASH_UDF`. It must return lowercase hex SHA-256 of the UTF-8 text.
- **`paginate` raises LIMIT_EXCEEDED** if the outermost LIMIT or OFFSET is not an integer literal. The guard guarantees that for caller SQL; WP-3 must build literal limits.
