# WP-1 handoff: connectors and namespace catalog

Branch `wp-1`. Gates on the final tree: `ruff check` clean, `ruff format --check` clean,
`mypy` (strict) clean, `pytest -q`: `183 passed, 2 skipped, 97 xfailed` (the 2 skips are
the Postgres tests, which need `WARDED_TEST_POSTGRES_URL`; the xfails belong to other
packages).

The embedded-connector tests need the demo databases. The repo does not have
`demo/generate.py` yet (WP-7), so I copied the generated `shop.sqlite` and
`marketing.duckdb` from `<staging>/demo/data/` into `demo/data/` (gitignored) to run them.
Without the files, the `demo_data` fixture skips those tests.

## Built

| Module | Public behaviour |
|---|---|
| `connectors/__init__.py` | `create_connector(source, project_dir=, limits=)` picks the connector by source type, imports drivers lazily and never connects. A missing networked driver raises CONFIG_INVALID naming the extra (`pip install 'warded[snowflake]'`). |
| `connectors/base.py` | `native_to_data_type` (SQLite affinity rules; DuckDB, Postgres, MySQL, Snowflake `NUMBER(p,0)`, BigQuery `TIMESTAMP` as tz-aware; arrays and structs are `Opaque`). `fetch_bounded` reads at most `max_rows + 1` rows. `classify_backend_error` maps driver errors to TIMEOUT, RESULT_TOO_LARGE, SOURCE_UNAVAILABLE or SOURCE_ERROR, keeps the first line only and strips URLs and `password=`-style values. `Watchdog` runs `cancel` at most once, under a lock that `__exit__` also takes, so it never interrupts the next statement. Extra helpers: `scope_allows` (applies `expose`), `first_line`. |
| `connectors/sqlite_conn.py` | `SqliteConnector`: `mode=ro` URI, `PRAGMA query_only`, authorizer allowing only SELECT/READ/FUNCTION/RECURSIVE (also denies reads of `sqlite_*` tables and file/extension functions), extension loading off, `SQLITE_LIMIT_ATTACHED = 0`, length limit, `warded_sha256` UDF, progress-handler deadline plus a watchdog calling `interrupt()`. Pooled connections (`pool_size`), one thread each. Introspection uses a separate connection that callers never see. |
| `connectors/duckdb_conn.py` | `DuckDBConnector`: `read_only=True`, `enable_external_access=false`, no extension autoinstall or autoload, `memory_limit`, `threads`, then `lock_configuration=true`. One database instance per connector; each statement runs on its own `cursor()`, and a watchdog interrupts that cursor only. Native catalog is `current_database()`, default schema `main`. |
| `connectors/sqlalchemy_conn.py` | `SqlAlchemyConnector`, `hardening_for`, `DialectHardening`, plus `build_url`. Postgres: `default_transaction_read_only=on` and `statement_timeout` on each new connection; `SET TRANSACTION READ ONLY` and `SET LOCAL statement_timeout` per call; the watchdog calls psycopg `cancel()`. MySQL: session `READ ONLY` and `max_execution_time`. Snowflake, Databricks: session statement timeouts. BigQuery: `maximum_bytes_billed` through the engine's default job config. Secrets only come from `*_env` variables. Statements run with `no_parameters=True` (a `%` in SQL is never a placeholder) and `stream_results=True`. |
| `catalog/namespace.py` | `NamespaceCatalog`: sorted tree walk with node types, source status and kinds; `get`, `relations`, `source`; `resolve` (full or 1-3 trailing parts, exact then case-insensitive, visible relations only, `AMBIGUOUS_NAME` with at most 10 sorted candidates, `UNKNOWN_RELATION` with close visible names); `resolve_native` (see below). No Unicode normalization. `__warded*` never resolves. |
| `catalog/__init__.py` | `build_physical`, `build_catalog`, `PhysicalCatalog`. |

### `build_physical` rules

- Introspection scope comes from the source's `expose`. A source whose introspection raises
  `WardedError`, or that has no connector, stays listed with status `unavailable` and no
  relations. A warning is logged; startup does not fail.
- Catalog part: `default` for SQLite, DuckDB, Postgres and MySQL; the native catalog for
  Snowflake, BigQuery and Databricks. `backend_name` is `(schema, name)`, or
  `(native_catalog, schema, name)` for those three.
- `column_tags`: five-part patterns, `fnmatch` per part; every matching pattern adds its tags.
- `relation_security`: patterns of 1-4 parts (fewer parts cover a subtree). The most
  specific match wins (most literal parts, then most parts); on a tie the strictest
  stance wins. With no match: the source's `row_security` if it was set explicitly,
  otherwise `policies.defaults.row_security`.
- A malformed pattern raises CONFIG_INVALID (fail closed: an ignored `pii` pattern would
  leave a column unmasked).
- A source name equal to any schema name raises CONFIG_INVALID (case-insensitive).
  `build_catalog` repeats the check including `semantic` and the model names.
- Backend objects whose schema or name starts with `__warded` are skipped.

### `build_catalog`

Adds the `semantic` pseudo-source only when the registry has relations or models;
rejects semantic relations outside `semantic`; the catalog version is a SHA-256 over the
physical fingerprint (sources, relations, columns, tags, stances) and the registry
version.

### `resolve_native`

Tries an exact match first, then the dialect's identifier folding from SQLGlot's
normalization strategy: case-insensitive dialects (SQLite, DuckDB, Databricks)
compare both sides lower-cased; Postgres folds the written name to lower case and
Snowflake to upper case, then compares exactly with the catalogued name; MySQL, BigQuery
(case-sensitive table names) and unknown dialects match exactly only. A bare table looks only in the source's default schema
(unique across schemas when the source has none). A three-part name must start with one of
the source's `native_catalogs`. Semantic objects never resolve natively.

## Tests

- Pending markers removed: `tests/catalog/test_catalog.py` (all), `tests/connectors/test_embedded_connectors.py` (all), `tests/connectors/test_network_sources.py` (marker now only `postgres`; skips without a server).
- New: `tests/connectors/test_connector_units.py` (type mapping, bounded fetch, error
  classification and secret stripping, watchdog, introspection against
  `demo_relations()`, extra SQLite refusals including `VACUUM INTO` and `sqlite_master`,
  reuse after errors and timeouts, concurrency, missing files, hardening profiles, URL
  building, missing driver, no connect on create), `tests/catalog/test_build.py`
  (demo physical catalog equals `demo_relations()`, unavailable sources, name clashes,
  tag and stance patterns, malformed patterns, reserved names, multi-catalog backends),
  `tests/catalog/test_resolution.py` (ambiguity, exact over case-insensitive, filters,
  quoted names, candidates, homoglyphs, native rules per dialect, tree errors).
- Not run: the two Postgres tests. No Postgres server is available here and the rules
  forbid Docker; CI provides one. MySQL tests were not added.

## Deviations

1. **DuckDB timeout acceptance case.** `test_timeout_cancels[marketing]` used a 3-way cross
   join of `ad_spend_daily` (1,267 rows). DuckDB 2.0.1 counts that 2e9-row product in
   about 0.25 s, inside the 0.5 s budget, so the test could not pass on any correct
   connector. I changed the query to a 4-way cross join. The assertion (TIMEOUT within
   the budget) is unchanged. Please confirm.
2. `DialectHardening` gained two defaulted fields, `driver_module` and
   `statement_timeout`, and `sqlalchemy_conn` exports `build_url`. `connectors/base.py`
   exports `scope_allows` and `first_line`. `catalog` also re-exports `NamespaceCatalog`.
   All stub names and signatures are unchanged.
3. SQLite `SQLITE_LIMIT_LENGTH` is `max(max_value_bytes, 8 * max_sql_chars)`, not
   `max_value_bytes`. SQLite applies this limit to the SQL text too, and rendered SQL
   with inlined governed scans is longer than the caller's text. The shaper still
   enforces `max_value_bytes` per cell.
4. Row-security precedence adds `policies.defaults.row_security` after the source's
   explicit `row_security` (the stub named only patterns and the source default).

## Known limits

- The SQLAlchemy connector is unit-tested without a server. Postgres behaviour is only
  verified by the CI service job. MySQL, Snowflake, BigQuery and Databricks hardening is
  best effort and untested against live backends.
- MySQL has no driver-level cancel; it relies on `max_execution_time` (SELECT only).
- DuckDB's Python `execute` runs every statement in a multi-statement string. Connectors
  never parse SQL, so the guard is the barrier; read-only mode and the locked
  configuration make any extra statement harmless. DuckDB also accepts `CHECKPOINT` on a
  read-only database (a no-op).
- DuckDB caches one database instance per file within a process. A second connector for
  the same file joins the locked instance. If the file is already open elsewhere in the
  process with external access on, the connector refuses with SOURCE_UNAVAILABLE.
- SQLite virtual tables are not exposed. Result column `native_type` is empty for SQLite
  and for networked sources.
- Introspection truncation (`expose.max_relations`) is logged, but `SourceInfo` has no
  field to show it to callers.

## Contract change requests

1. **`warded.interfaces.Catalog.resolve_native`** (affects WP-2 binder): the parts carry
   no quoting information, so the catalog cannot tell `"Orders"` from `Orders` on
   Postgres or Snowflake. Proposal: add `quoted: Sequence[bool] | None = None` (one flag
   per part). Quoted parts would match exactly; unquoted parts would fold. Meanwhile the
   catalog tries an exact match first and folds only the written name for
   LOWERCASE/UPPERCASE dialects, which is correct when the binder passes SQLGlot-normalized
   names (`normalize_identifiers`). WP-2 should pass normalized identifier text.
2. **`warded.types.SourceInfo`** (optional, affects WP-6 listings): add
   `truncated: bool = False` so `list_namespace` can say that a source's listing hit
   `expose.max_relations`.

## Risks for other packages

- WP-2/WP-5: SQLite refuses SQL text longer than its length limit with "string or blob
  too big" (classified RESULT_TOO_LARGE). The limit is `8 * max_sql_chars`, at least
  `max_value_bytes`.
- WP-5: `FetchResult.rows` are driver values (`Decimal`, `datetime.date`, ...);
  `to_json_value` must shape them.
- WP-5: pass the remaining request budget as `timeout_s`; connectors use
  `min(timeout_s, source.statement_timeout_s)`.
