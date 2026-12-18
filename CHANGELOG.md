# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## 0.1.0 - unreleased

First release, not yet tagged.

### Added

- **Namespace and catalog**: one `source.catalog.schema.relation` namespace over
  physical tables and views and curated models and metrics, built by introspecting each
  source within configured scopes; permission-filtered listing, describe and BM25
  search.
- **Connectors**: SQLite and DuckDB through their native drivers with read-only hooks
  (SQLite authorizer and read-only mode; DuckDB with external access off and its
  configuration locked); Postgres and MySQL through SQLAlchemy; Snowflake, BigQuery and
  Databricks as extras. Statement timeouts with cancellation, bounded fetches.
- **SQL toolkit**: a guard (one read-only statement, allow-listed functions, literal
  limits, bounded value sizes, reserved names), a scope-aware binder that turns every
  table into a scan reference, qualification against the governed schema, column
  lineage, and rendering per dialect with SQLGlot.
- **Semantic layer**: YAML models shaped like Apache Ossie (datasets, fields,
  relationships, measures, simple, ratio and derived metrics, time grains), compiled per
  dialect; multi-leg and cross-source metrics; Ossie import and export.
- **Policy engine**: deny-by-default grants with `discover`, `query`, `explain_any` and
  `audit`; column include and exclude rules closed over join keys; masks (`null`,
  `redact`, `hash`, `partial`, `band`, `expression`) and row rules (attribute, subject,
  group, `via` parent, SQL, combinators) applied at the scan on every path; restricted
  tags; one sealed `govern` step; `explain_grants`, `audit_grants` and a policy linter.
- **Planning and execution**: single-source push-down, cross-source plans federated in
  an in-memory DuckDB with fragment caps, an optional TTL cache keyed on governed SQL,
  result shaping with annotations, and HMAC-signed stateless cursors.
- **Service and surfaces**: the `Warded` service (identity, one active role, limits,
  concurrency budgets, audit on every call); MCP over stdio and stateless Streamable
  HTTP with nine read-only tools; a REST API; a CLI (`warded check`, `ls`, `describe`,
  `search`, `sql`, `semantic`, `explain`, `grants`, `audit-grants`, `serve`, `models`,
  `eval`).
- **Demo**: a synthetic SQLite shop and DuckDB marketing database, two models, four
  personas and 20 semantic cases with exact expected rows.
- **Evals**: the semantic runner (20/20), a 225-case guardrail attack corpus with a
  validator, side-effect checks and a per-role policy oracle (0 leaks, 0 over-blocks),
  and an optional BIRD mini-dev runner that measures execution accuracy and guard
  compatibility.
- Error codes `AMBIGUOUS_COLUMN` and `PRIVILEGE_DENIED`; `WardedError.query_id`;
  `SourceInfo.truncated`; a per-call statement timeout in `PageSpec`.

### Security

Fixed before release, after two independent reviews (details in
[docs/DECISIONS.md](docs/DECISIONS.md) sections 4 and 5):

- Critical: a self-reference inside `WITH RECURSIVE` could reach DuckDB as an unbound
  table and be read ungoverned. CTEs are now bound by the strictest recursion rule and
  renamed to reserved names, and `govern` and the planner verify that every table is a
  governed scan or a CTE in scope.
- A pinned SQL call that named no table skipped the source gate.
- A model field exclusion could be read back through a join key.
- Backend error text, `explain_query` output and value-building functions could leak or
  exhaust more than allowed; refused SQL left thin audit records; unpinned SQL was
  checked against one dialect's allow-list and run in another.
- Values built in a CTE, derived table or recursive CTE escaped the value-size bound.
  The bound now follows values through every scope and refuses growth in a recursive
  CTE and string aggregates over windows, and every value fetched from a backend is
  checked against `max_value_bytes`.
- Naming a source the caller could not discover confirmed that it exists, and
  `/readyz` listed every source and the config version. Such a source now fails exactly
  like a missing one, and `/readyz` answers only its status.
- REST requests refused before the service ran were not audited, and some refusals
  lacked the SQL fingerprint.
- A self `NATURAL JOIN` ended in INTERNAL_ERROR; SQLGlot analysis failures now map to
  stable codes.
- `search_glossary` marked denied fields queryable; DuckDB-only constructs on SQLite
  ended in SOURCE_ERROR and now run in the federation engine; backend error text reached
  the default log and is now logged only with `warded --debug`.
