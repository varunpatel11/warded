# WP-5 handoff: planning and execution

Branch `wp-5`. Owner files only: `src/warded/plan/**`, `src/warded/exec/**`,
`src/warded/cursor.py`, `tests/plan/**`, `tests/exec/**`, plus this note.

## Built

| Module | Public names | Notes |
|---|---|---|
| `warded.cursor` | `HmacCursorCodec(key, ttl_s)`, `HmacCursorCodec.from_config(CursorConfig, environ=)` | `base64url(zlib(json)) + "." + base64url(HMAC-SHA256)`; key >= 16 bytes (CONFIG_INVALID otherwise) |
| `warded.plan.planner` | `PlannerImpl`, `HUB_DIALECT` | seal check, single-source push-down, cross-source split |
| `warded.plan.paging` (new) | `page_take(page)`, `page_flags(page, returned=, overflow=)` | one place for page, probe-row and truncation arithmetic |
| `warded.exec.executor` | `ExecutorImpl` | final fragment or parallel fragments + hub remainder |
| `warded.exec.federation` | `FederationEngine`, `duckdb_type_for` | locked-down in-memory DuckDB per query; context manager |
| `warded.exec.cache` | `TtlCache`, `estimate_bytes` | TTL + LRU, thread-safe |
| `warded.exec.shaping` | `shape_result`, `to_json_value` | values, page bytes, cursors, annotations, next steps |

## Tests

- Acceptance markers removed: `tests/plan/test_planner.py` (4), `tests/exec/test_exec.py` (8, counting parametrized cases).
- Added: `tests/exec/test_exec_units.py` (cursor tamper/TTL/key, values, cache LRU and
  copies, engine lockdown/timeout/types, paging, executor retries and deadline, shaping
  bytes and value caps) and `tests/plan/test_plan_execute.py` (planner + executor +
  shaper on tiny SQLite and DuckDB files with stand-in connectors).
- `tests/plan/conftest.py` substitutes WP-2 `render`, `paginate` and `profile` only
  while they still raise `NotImplementedError`; once WP-2 lands the real ones are used.
- Gates at head: `ruff check` and `ruff format --check` clean, `mypy` (strict) clean,
  `pytest -q`: **147 passed, 24 skipped, 83 xfailed** (all xfails belong to other WPs).

## Behaviour

**Planner.** `verify_seal` first (INTERNAL_ERROR on any change). Works on copies; the
governed query is never mutated (tested), and every governed select reaches a backend
only through `inline_scans`, verbatim.

- One source, profile supports the constructs (FULL OUTER JOIN check): inline, paginate
  the outer query, render in the source dialect. One `final` fragment, `row_cap =
  page_take(page)`.
- No scans: pinned source if any, else the query runs in the empty hub engine.
- Cross-source: CROSS_SOURCE_DENIED when `federation.enabled` is false or any scanned
  source opts out (`details.refused`). Then:
  - single-source non-recursive top-level CTEs become whole fragments, carrying the
    CTEs they read; a pushed CTE read only by other pushed CTEs gets no fragment;
  - each remaining scan becomes `SELECT <needed cols> FROM (<governed>) AS "a" WHERE
    <conjuncts>`; columns are pruned by SQLGlot scope analysis and fall back to all
    governed columns whenever attribution is uncertain (stars, unqualified columns);
  - a conjunct is pushed only if it reads that scan alone and uses only columns,
    literals, comparisons, IN-lists, BETWEEN, LIKE/ILIKE, IS, NOT/AND/OR and arithmetic,
    and the scan is not on the null-supplying side of an outer join (no RIGHT/FULL join
    in that SELECT; the scan's own join is inner/cross). Pushed conjuncts also stay in
    the remainder, so pushdown only reduces fetched rows;
  - fragment table names `fN` skip every identifier already used in the query;
  - every cross-source fragment has `row_cap = limits.fragment_max_rows`.
- A single source that cannot run FULL OUTER JOIN moves the join to the hub (warning),
  or raises UNSUPPORTED_SQL when federation is unavailable for it.
- Warnings: fragments with no pushed filter; `unordered_pagination` on continuation
  pages (offset > 0) without ORDER BY.

**Executor.** Final fragment: `connector.execute(sql, max_rows=row_cap)`; `page_flags`
turns the probe row into `has_more` or `truncated` (a caller LIMIT ending the result is
neither). Federated: fragments in a bounded thread pool (<= 4); overflow ->
FRAGMENT_TOO_LARGE with `details.fragment/source/row_cap/scans`; load into a fresh
`FederationEngine`, run the remainder with `max_rows = page_take`. Timeouts are
`min(statement_timeout_s, ctx.remaining_s())`; an exhausted deadline is TIMEOUT before
any call. SOURCE_UNAVAILABLE is retried twice with jittered backoff inside the
deadline. Cache key: `sha256(source | dialect | sql | config_version | max_rows)`;
`cached` is true when any fragment came from cache, `cache_age_s` is the oldest.

**Federation engine.** `enable_external_access=false`, extension autoload/install and
community extensions off, `memory_limit`/`threads` from config, then
`lock_configuration=true` (tests: SET, ATTACH, INSTALL, COPY TO, `read_csv` all
refused). Loads with batched `INSERT ... VALUES (?, ...)`; declared types are used when
every value fits, else inferred from values (VARCHAR for mixed columns, values
stringified). OOM -> RESULT_TOO_LARGE; watchdog interrupt -> TIMEOUT; other engine
errors -> SOURCE_ERROR (`details.source = "federation"`).

**Shaping.** Values per the module docstring; timedelta -> `PT<seconds>S`; lists and
structs recurse. A value over `max_value_bytes` -> RESULT_TOO_LARGE. Rows are added
until `max_page_bytes` (minus a 4 KB allowance for the envelope) would be exceeded;
the rest continue via `next_cursor` with a warning (at least one row is always
returned). `total_rows` only on the last page and never when truncated. Annotations:
`truncated` + `truncated_reason="max_rows"` + `max_rows` (always set), `filtered` and
`row_rules_applied` (restricting rules over all scans), `masked_columns` (from
`plan.output`), `cached`, `federated`, `sources`, `unordered_pagination` (multi-page and
no ORDER BY), warnings. `next_steps`: the next page (cursor + role) and
`explain_query` for the same request (both always allowed for the caller).

## Deviations

- **No Arrow load path.** `pyarrow` is not a dependency and is not installed, so the
  Arrow branch could not be tested; loads always use batched inserts.
- **`truncated_reason="max_page_bytes"` is never set.** Page-byte shortening keeps
  `truncated=false` and returns a cursor (rows were deferred, not dropped); a warning
  says so. See CR-2.
- **Column types for fragment loads** come from the scan policy for single-scan
  fragments and from value inference otherwise (see CR-1).
- `source_federation` missing a source falls back to the catalog's
  `SourceInfo.federation`; an unknown source is treated as opted out (fail closed).

## Integration notes for WP-6

- Build the codec with `HmacCursorCodec.from_config(config.cursor, environ=environ)`.
- Pass `PageSpec(offset, page_size, max_rows, user_limit=bound.user_limit)`. Without
  `user_limit` results are still correct (paginate reads the AST's LIMIT).
- For a call made with only `cursor`, pass the decoded `payload.request` as `request`
  to `shape_result`, so the next cursor carries the original request. `shape_result`
  drops `cursor` and `page_size` from it.
- `explain_query` can show `plan.fragments[*].sql` and `plan.remainder_sql` directly.
- For semantic ROAS, the order-lines-plus-attribution leg reads two sources, so its
  scans are split per scan; the spend leg is pushed down whole as a CTE fragment.

## Limits

- CTE pushdown covers top-level non-recursive CTEs only; nested CTEs are handled per
  scan. Aggregate pushdown below joins and fragment fusion are future work (DESIGN 9.2).
- Engine memory is bounded by `memory_limit`, but fragment rows are held in Python
  before loading (bounded by `fragment_max_rows` per fragment).
- Fragment threads that outlive a deadline finish on their connector timeout; the
  executor does not wait for them.

## Contract change requests

- **CR-1** `warded.ir.Fragment`: add `column_types: tuple[DataType, ...] = ()` (output
  types per fragment column, filled by the planner from the governed scan or lineage).
  Today the executor infers types for CTE fragments from values, which can widen a
  column to VARCHAR on SQLite's dynamic typing. Affects WP-5 only (additive default).
- **CR-2** `warded.results.Annotations.truncated_reason`: document that
  `max_page_bytes` is not a truncation (page shortened, cursor returned), or drop the
  literal. Current contract text ("rows beyond it were not returned") conflicts with
  DESIGN 9.4 ("page shortened; has_more and a cursor"). Affects WP-5, WP-6 docs.

## Risks found

- SQLGlot 30.41 stores WITH and FROM under `args["with_"]` and `args["from_"]` (not
  `with`/`from`); code reading `args["with"]` silently sees no CTEs.
- `warded.sql.__init__` re-exports `render`, so `warded.sql.render` resolves to the
  function, not the module; monkeypatch by module object (`warded.plan.planner`).
