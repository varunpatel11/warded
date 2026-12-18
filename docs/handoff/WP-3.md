# WP-3 handoff: semantic registry, compiler, Ossie, glossary search

Branch `wp-3`. Files changed: `src/warded/semantic/{_model,registry,compiler,ossie}.py`,
`src/warded/search/bm25.py`, `tests/semantic/*`, this note. No frozen file changed.

## Built

| Module | Public names | Behaviour |
|---|---|---|
| `semantic/registry.py` | `build_registry`, `SemanticRegistryImpl`, `parse_canonical`, `metric_inputs` | Validates every model against `physical` and indexes datasets (kind `model`, columns = non-hidden fields) and metrics (kind `metric`) under `semantic.<domain>.<model>`. All problems are collected into one CONFIG_INVALID with `details.errors = [{file, loc, msg}]`. |
| `semantic/compiler.py` | `SemanticCompilerImpl`, `truncate` | DESIGN 8.4: metric resolution, legs, BFS join paths, grains, filters, ratio/derived metrics, multi-leg CTEs. |
| `semantic/_model.py` | internal specs | Compiled model: fields, measures, edges, join planner, field expansion. |
| `semantic/ossie.py` | `export_ossie`, `import_ossie`, `OSSIE_VERSION`, `WARDED_VENDOR` | Flat Ossie 0.3 documents; lossless round trip through `nonportable_extensions[vendor_name=warded]`. |
| `search/bm25.py` | `BM25Index`, `build_index`, `tokenize` | Standard-library BM25 (k1 1.2, b 0.75) over relations and semantic fields. |

### Registry rules

- A dataset with no declared fields exposes every physical column as a field.
- A field declared `Date`/`DateTime`/`DateTimeTz` over a non-time physical column is
  cast once in its expression (`CAST(order_date AS DATE)`). SQLGlot renders this as
  `DATE(order_date)` on SQLite, which returns `YYYY-MM-DD`, so SQLite text dates work.
- `is_time` defaults from the datatype (Ossie rule); `time_grains` defaults to all
  grains for time fields.
- Measures must aggregate, keep every column inside an aggregate, and read only
  fields reachable many-to-one / one-to-one. `additive` = all aggregates are SUM or
  non-DISTINCT COUNT, unless given.
- Simple metric `datatype` defaults to Integer (COUNT only) or Decimal; ratio Float;
  derived Decimal.
- `MetricView.time_dimension`: the metric's own, else the shared
  `default_time_dimension` of its base datasets (aov -> `orders.order_date`).
- `dimensions_for(metric)`: fields reachable from *every* base dataset (ROAS: campaigns
  fields only), hidden fields excluded.

### Compiler rules

- Metric names: exact, then case-insensitive, on 1-4 trailing address parts, among
  visible metrics only. Several hits -> AMBIGUOUS_NAME; none -> UNKNOWN_METRIC with
  close visible names as candidates. Metrics from two models -> INVALID_SEMANTIC_QUERY.
- Dimensions and filter fields: `dataset.field`, or a bare field unique across visible
  datasets. Hidden, invisible or unknown -> UNKNOWN_DIMENSION.
- Each dataset of a leg is one scan (`s1`, `s2`, ...). Aliases are dataset names (one
  leg) or `<dataset>_<leg>` (several legs). Joins are LEFT JOINs.
- Metric filters: identical across a leg -> leg WHERE. Different -> each filtered
  aggregate reads `CASE WHEN <filter> THEN <arg> END`; WHERE is their OR when every
  metric is filtered.
- Multi-leg: CTEs `l1`, `l2`, ... with columns `d0..` and `m_<metric>`; FULL OUTER JOIN
  on `COALESCE(prior legs) IS NOT DISTINCT FROM` each dimension; CROSS JOIN with no
  dimensions; `COALESCE(x, 0)` for additive measures.
- ORDER BY repeats the output expressions (not aliases), so it survives any wrapping;
  default is dimensions ascending. `limit` goes into the AST and `user_limit`.
- `requested`: the written metrics (kind METRIC) plus each dataset whose fields were
  used as dimensions or filters (kind MODEL, `columns` = field names). Inputs of
  ratio/derived metrics are not requested (the curated metric is the access path).
- Time truncation calls `warded.sql.dialects.truncate_time`; while it raises
  NotImplementedError the fallback is `CAST(DATE_TRUNC('<GRAIN>', x) AS DATE)`.

### Ossie rules

- Export: `version: 0.3.0.dev0`, flat document. String sources become
  `{kind: table, identifier: [4 parts]}`. Fields without an expression export
  `{sql: <name>}`. Measures and Ossie dataset metrics both become dataset `metrics`.
  Simple metrics become `SUM(dataset.measure)` (MAX/MIN when the measure is one),
  with the filter folded into `CASE WHEN`; ratios `CAST(n AS DOUBLE) / NULLIF(d, 0)`.
  The warded entry holds domain, owner, source text, measure names, additive flags,
  `default_time_dimension`, implicit expressions, time grains, tags and metric wiring.
- Import: any `0.3.x` version. Plain Ossie: `AGG(dataset.measure)` -> simple metric;
  a single aggregate over one dataset's columns -> new measure `<metric>_measure` plus
  a simple metric; arithmetic over metric names -> derived. Wrapped documents,
  non-table sources and other shapes raise CONFIG_INVALID.

## Verification

- `uv run pytest -q`: `108 passed, 24 skipped, 86 xfailed`. `tests/semantic`: 38 passed
  (9 acceptance tests, pending marker removed; 29 added). Ruff, format and mypy strict
  are green.
- Scratch check outside the repo: compiled all 20 cases in
  `<staging>/demo/expected/semantic_cases.yaml`, inlined each scan as a plain table read
  plus the marketing EMEA rules, and ran the SQL in DuckDB on the staged demo data.
  All 18 data cases matched the expected rows (2-decimal tolerance). c13 and c20
  compile with full visibility; they rely on governance (see Risks).

## Deviations

- `SemanticCompilerImpl.__init__` needs the `SemanticRegistryImpl` from
  `build_registry` (TypeError otherwise): `MetricView` does not carry a simple
  metric's measure and filter or a ratio's numerator/denominator in structured form.
  See CCR-1.
- `MetricView.expression` is human-readable: `SUM(...) WHERE <filter>`,
  `revenue / order_count`, or the derived expression.

## Deferred

- Per-dialect field expressions (`nonportable_dialects`) are accepted, but only the
  `duckdb` entry is used (canonical); other dialect overrides are ignored.
- dbt `osi_document.json` was not tested; if dbt emits a wrapped document, unwrap it
  before calling `import_ossie`.

## Contract change requests

- **CCR-1** `warded/ir.py` `MetricView`: add optional `measure: str | None`
  (`dataset.measure`), `filter_sql: str | None`, `numerator: str | None`,
  `denominator: str | None`. Why: a compiler (or WP-6 `describe_relation`) could then
  work from the protocol alone. Affects WP-3 (drop the concrete-registry check) and
  WP-6 (can show the wiring). Not blocking.

## Risks for other packages

- **WP-2**: `truncate_time` receives `CAST(col AS DATE)` for SQLite text dates; the
  SQLite rewrite must accept it (SQLGlot renders that cast as `DATE(col)`). SQLGlot
  renders the fallback `TimestampTrunc` as invalid `TIMESTAMP_TRUNC` on SQLite, so the
  profile must rewrite it. Multi-leg queries need null-safe equality on every target.
- **WP-4**: c13 (marketing, `customers.id`/`customers.email`) must fail on the
  requested object `semantic.default.commerce.customers` with columns `{id, email}`
  against the grant's `columns.exclude`. c20 (analyst `spend`) fails as UNKNOWN_METRIC
  when the visibility hides `semantic.default.growth`. Output types are not in
  `BoundQuery`: ratio outputs are DOUBLE, counts are integers.
- **WP-5**: leg `l1` of ROAS reads shop and marketing in one CTE, so it is split per
  scan (DESIGN 9.2 b); leg `l2` is single-source. ORDER BY expressions repeat the
  select expressions.
- **WP-7**: the cases name columns `order_date_month`, `customer_id` and round money to
  2 and ratios to 4 decimals; warded returns `orders.order_date__month`,
  `customers.id` and unrounded values. Map names by position and compare with that
  rounding.
