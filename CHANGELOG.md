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
- **SQL toolkit**: a guard (one read-only statement, a default-deny function allow-list
  per dialect, literal limits, caps on CTEs, set operations and query blocks, bounded
  value sizes, reserved names), a scope-aware binder that turns every
  table into a scan reference, qualification against the governed schema, column
  lineage, and rendering per dialect with SQLGlot.
- **Semantic layer**: YAML models shaped like Apache Ossie (datasets, fields,
  relationships, measures, simple, ratio and derived metrics, time grains), compiled per
  dialect; multi-leg and cross-source metrics; Ossie import and export.
- **Policy engine**: deny-by-default grants with `discover`, `query`, `explain_any` and
  `audit`; column include and exclude rules closed over join keys; masks (`null`,
  `redact`, `hash`, `partial`, `band`, `expression`) and row rules (attribute, subject,
  group, `via` parent, SQL, combinators) applied at the scan on every path; restricted
  tags; one sealed `govern` step; `check_access`, `review_grants` and a policy linter.
- **Planning and execution**: single-source push-down, cross-source plans federated in
  an in-memory DuckDB with fragment caps, an optional TTL cache keyed on governed SQL,
  result shaping with annotations, and HMAC-signed stateless cursors.
- **Containment**: the query tools run in sandbox worker processes, forked from a
  preloaded helper; the server stops a worker above `limits.max_memory_mb` (default
  1,024 MB, Linux) or past the call's deadline, and the next call gets a fresh one.
  DuckDB spills to disk only in workers, each into a private directory capped by
  `limits.max_spill_mb` (default 1,024) and removed when the worker exits.
- **HTTP limits**: REST and MCP over HTTP refuse a request body above
  `limits.max_request_bytes` (default the larger of 1 MiB and 8 x `max_sql_chars`) with
  413 before reading it, and a request line with headers over 16 KiB; check credentials
  from the headers before reading any body, and never parse the body of a request
  without valid credentials; count a known caller's body before parsing it and refuse
  more than `limits.max_request_values` (default 10,000) JSON values. At most
  `server.max_connections` (default 64) connections are open at once, idle keep-alive
  ones included. MCP over HTTP has warded's own gate in front of the MCP SDK.
- **Service and surfaces**: the `Warded` service (identity, one active role, limits,
  concurrency budgets, audit on every call); MCP over stdio and stateless Streamable
  HTTP with nine read-only tools; a REST API; a CLI (`warded check`, `ls`, `describe`,
  `search`, `sql`, `semantic`, `explain`, `grants`, `review-grants`, `serve`, `models`,
  `eval`).
- **Demo**: a synthetic SQLite shop and DuckDB marketing database, two models, four
  personas and 20 semantic cases with exact expected rows.
- **Evals**: the semantic runner (20/20), a 239-case guardrail attack corpus with a
  validator, side-effect checks and a per-role policy oracle (0 leaks, 0 over-blocks),
  and an optional BIRD mini-dev runner that measures execution accuracy and guard
  compatibility.
- Error codes `AMBIGUOUS_COLUMN` and `PRIVILEGE_DENIED`; `WardedError.query_id`;
  `SourceInfo.truncated`; a per-call statement timeout in `PageSpec`.

### Changed

- **Breaking (0.x):** six tools are renamed. Clients that call them by their old names
  must switch; their arguments, results and behaviour are unchanged.

  | Old tool | New tool | Old REST route | New REST route |
  |---|---|---|---|
  | `query_sql` | `run_sql` | `POST /v1/query/sql` | `POST /v1/run/sql` |
  | `query_semantic` | `run_metrics` | `POST /v1/query/semantic` | `POST /v1/run/metrics` |
  | `explain_query` | `explain_plan` | `POST /v1/explain/query` | `POST /v1/explain/plan` |
  | `explain_grants` | `check_access` | `POST /v1/explain/grants` | `POST /v1/check/access` |
  | `describe_relation` | `describe_object` | `GET /v1/relations/{name}` | `GET /v1/objects/{name}` |
  | `audit_grants` | `review_grants` | `GET /v1/audit/grants` | `GET /v1/review/grants` |

  The new names apply to MCP tool names, REST operation ids, the `Warded` and policy
  engine methods, the `tool` field of audit records, the tool a cursor is bound to (a
  cursor issued under an old name is refused with INVALID_CURSOR) and the files under
  `docs/schemas/tools/`. The request and response models are now `RunSqlRequest`,
  `RunMetricsRequest`, `ExplainPlanRequest`, `ExplainPlanResponse`,
  `CheckAccessRequest`, `DescribeObjectRequest`, `ReviewGrantsRequest` and
  `ReviewGrantsResponse`. The CLI command `audit-grants` is now `review-grants`; the
  other commands keep their names.

### Security

Fixed before release, after five rounds of security review (details in
[docs/DECISIONS.md](docs/DECISIONS.md) sections 4 to 8):

- Critical: a self-reference inside `WITH RECURSIVE` could reach DuckDB as an unbound
  table and be read ungoverned. CTEs are now bound by the strictest recursion rule and
  renamed to reserved names, and `govern` and the planner verify that every table is a
  governed scan or a CTE in scope.
- A pinned SQL call that named no table skipped the source gate.
- A model field exclusion could be read back through a join key.
- Backend error text, `explain_plan` output and value-building functions could leak or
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
- Queries could still exhaust memory or CPU past the static checks (a probe reached
  12 GB), and analysing a 45,000-item IN list took 113 s. Query tools now run in sandbox
  workers that the server stops above `max_memory_mb` (RESULT_TOO_LARGE) or past the
  deadline (TIMEOUT); the static checks are defence in depth. Audit redaction of
  literals, the cause of the slow IN list, is linear.
- Typed functions were allowed unless denied, so `approx_quantiles(x, n)` (rendered as
  n + 1 literals) and `zipf` (rendered as a `RANGE` row generator) ran. Functions are
  now default-deny per dialect, and rendered SQL is checked again for row generators.
- The size model kept an aggregate's per-row copy count, so aggregates of aggregates
  were unbounded; printf widths behind positional arguments or the `,` and `!` flags
  were missed; unknown functions were guessed. Aggregates now multiply by their group
  size, format strings are parsed completely, and unmodelled functions are refused.
- Semantic results, explain output, warnings and errors named sources the caller could
  not discover; they now say `semantic`. Columns hidden by restricted tags showed in
  search and describe and could be told apart from missing fields; they are now left
  out everywhere and fail like missing fields.
- A 3,000-CTE chain ended in INTERNAL_ERROR; CTEs, set operations and query blocks are
  capped (LIMIT_EXCEEDED). `COLUMNS(...)` returned wrong columns in the federation engine
  and is refused (UNSUPPORTED_SQL). A short cursor key was stretched or accepted; keys
  under 32 bytes are now a configuration error.
- REST read and parsed a request body of any size before it checked credentials: an
  unauthenticated 300 MB body grew the server by 825 MB, and 750 MB killed it. A body
  over `limits.max_request_bytes` is now refused with 413 before it is read, declared or
  streamed, on REST and MCP over HTTP; REST checks credentials from the headers before
  it reads any body; uvicorn runs with the h11 parser's 16 KiB header limit and a
  connection cap.
- DuckDB spilled beside the source database or in the working directory, up to 90% of
  the free disk, and killed workers left their files behind. Spill files now live only
  in each worker's private directory, within `limits.max_spill_mb`. While the server
  runs, it removes a worker's files once the worker has exited, however the worker
  stopped; if the server dies, the zygote removes them; if the zygote is killed with it,
  the next server to start a sandbox removes them (see the fifth review below).
- A lambda that ignores its element (`list_transform(..., x -> '<1,000 characters>')`,
  or one returning a list under `flatten`) passed the size model; what a lambda adds is
  now counted once per element.
- A PIVOT statement used as a derived table ended in INTERNAL_ERROR; nested PIVOT and
  UNPIVOT are refused (UNSUPPORTED_SQL), as is any SQL that fails an assertion inside
  SQLGlot.
- Idle workers could hold half of `max_memory_mb` each; they are now retired above a
  quarter of it (at least 128 MiB) and after 1,000 calls. The deadline now starts when a
  call arrives, and starting a worker counts against it under the memory watchdog. The
  zygote stops when the last service using it closes. The package metadata names Linux
  and macOS, not "OS Independent".
- An unauthenticated JSON body within the size limit was still parsed: 1 MiB of empty
  lists became about 25 MB of Python objects, on the event loop, and REST read it to
  fingerprint its SQL; 60 concurrent requests took a server from 115 MB to 1.6 GB, and a
  second burst killed it. MCP over HTTP let its SDK buffer and parse the JSON-RPC body
  before any tool checked the token. Now neither surface parses or tokenizes anything of
  a request without valid credentials: its body is only hashed as it arrives
  (`sha256-body:` in the audit record), and MCP over HTTP has warded's own gate in front
  of the SDK, on every path but the health check (401, and 413 with the connection
  closed, before the SDK reads a byte). A
  known caller's body is counted before it is parsed: above `limits.max_request_values`
  (new, default 10,000) JSON values it is INVALID_REQUEST. JSON is read as UTF-8 only.
  The service hashes, and never tokenizes, the SQL of a caller whose credentials are
  refused. Measured with 10 concurrent such bodies: at most +22 MiB, from +140 to +240
  MiB.
- A server killed together with its zygote (a container stop, a cgroup out-of-memory
  kill) left its runtime directory and any spill files behind. Each runtime directory
  now holds an owner lock, and the next sandbox to start removes the directories whose
  lock nobody holds.
- The 16 KiB limit on a request line with headers held only for headers that arrived in
  pieces; a head that arrives whole is now refused with 431 above it too. A client still
  sending an oversized body may see the connection reset before it reads the 413
  (documented).
