# Integration decisions

Decisions taken while the seven work packages were merged into one release (0.1.0).
[DESIGN.md](DESIGN.md) is the specification; it has been updated to match everything
below. Each entry says what was decided and why.

## 1. Merge

The packages were merged in dependency order, each as a real merge commit: WP-1
(connectors, catalog), WP-2 (SQL toolkit), WP-3 (semantic layer), WP-4 (policy engine),
WP-5 (planning and execution), WP-6 (service and surfaces), WP-7 (evals, corpus, demo).
No two packages edited the same file and none edited a frozen contract, so every merge
was clean. Every defect found afterwards came from running the real components together
(section 3).

## 2. Contract change requests

| # | Request (from) | Decision | Why |
|---|---|---|---|
| C1 | `Catalog.resolve_native`: per-part `quoted` flags (WP-1, WP-2) | **Rejected**, replaced by a documented contract | The binder already knows the dialect's rules, so it normalises each part once (unquoted parts fold as the backend folds them, quoted parts stay exact) and the catalog compares exactly, then case-insensitively only for case-insensitive dialects. It never folds a second time. One normaliser instead of two that must agree. A test runs the real binder against the real catalog for every case rule. |
| C2 | `SourceInfo.truncated` (WP-1) | **Accepted** | A listing that hit `expose.max_relations` must say so, or an agent concludes a relation does not exist. `list_namespace` entries carry it. |
| C3 | `inline_scans` should keep a scan reference's PIVOT, TABLESAMPLE, joins and alias column lists (WP-2) | **Rejected**, and the function now fails closed | The binder refuses those constructs with UNSUPPORTED_SQL, so no query needs them. Carrying them across would put caller-shaped syntax around governed selects. `inline_scans` now raises INTERNAL_ERROR if a scan reference carries anything but a name and an alias, so a future binder change cannot drop them silently. |
| C4 | `AMBIGUOUS_COLUMN` in the COLUMN_DENIED family (WP-2) | **Accepted** | Reporting an ambiguous column as UNKNOWN_COLUMN sent agents looking for a column that exists. The new code carries the qualified candidates (HTTP 409). |
| C5 | `MetricView` structured `measure`, `filter_sql`, `numerator`, `denominator` (WP-3) | **Rejected** for v1 | `describe_relation` shows the human-readable definition and the metric's inputs, which is what callers need. The structured fields would freeze the compiler's internal metric shape into the IR for no current caller. Revisit if a second compiler appears. |
| C6 | `PRIVILEGE_DENIED` (AUTH, 403) for a missing `explain_any` or `audit` (WP-4) | **Accepted** | RELATION_DENIED was misleading: nothing about the relation was denied. |
| C7 | Record WP-4's deviations in DESIGN 7.4 and 7.7 (WP-4) | **Accepted** | New lint codes, empty `any_of`/`all_of` compile to FALSE (fail closed), `partial` masks hide short values entirely, `via` drops orphans (section 3). All are safer than the original text. |
| C8 | Semantic relations in the test `FakeCatalog` (WP-4) | **Rejected** | Tests that need semantic objects now run on the real catalog and registry built from the demo project, so there is no second, hand-maintained model of them. `FakeCatalog` stays physical-only for unit tests. |
| C9 | `Fragment.column_types` (WP-5) | **Rejected** | On SQLite, declared types are advisory and stored values can disagree. Loading federation tables by declared type would turn such rows into load errors; inferring from values widens safely. Callers see each output column's type from the plan's lineage, not from the federation table. |
| C10 | `truncated_reason` versus DESIGN 9.4 (WP-5) | **Accepted**: `truncated_reason` is `"max_rows"` or null | Shortening a page to fit `max_page_bytes` returns `has_more` and a cursor, so nothing is lost and it is not truncation. Only the `max_rows` cap truncates. |
| C11 | `warded.surfaces` allowed in the architecture test (WP-6) | **Accepted** | The CLI must start the MCP and REST servers. The `importlib` workaround satisfied the test's letter and evaded its intent; the CLI now imports `warded.surfaces` lazily and the test allows exactly that. |
| C12 | `WardedError.query_id` (WP-6) | **Accepted** | Every surface needs the query id in `ErrorDetail`. An attribute replaces the `__dict__` side channel and `service.error_detail()`. |
| C13 | Per-call statement timeout to the executor (WP-6) | **Accepted** as `PageSpec.statement_timeout_s` | A role's lower `statement_timeout_s` could not reach connectors. The executor now uses the minimum of the server limit, the call's limit and the remaining request budget. A test proves a role limit cancels a slow statement. |
| C14 | `PolicyEngine.field_access` (WP-6, optional) | **Rejected** | `describe_relation` reads field access from `explain_grants`, which is the one place that computes it (now including the key closure of section 4, F3). A second method would be a second implementation to keep in step. |
| C15 | Wire the `warded eval` CLI stubs (WP-7) | **Done** | `warded eval semantic` and `warded eval governance` call the same runners as `python -m warded.evals`; the exit code is 1 when any case fails. |

## 3. Reconciled behaviour

- **`via` rules and orphan rows.** WP-4's engine keeps a child row only when its key
  matches a *visible* parent row, so orphans and NULL keys are dropped. WP-7's policy
  oracle dropped only children of filtered parents. The engine's rule is the safer
  denial, and every demo expectation still holds (the demo data has no orphans), so it
  is the documented behaviour (DESIGN 7.4). The oracle, its README and the corpus-oracle
  tests now use it, with orphan and NULL-key rows added to the test data.
- **WP-6's ambiguous "customers" test.** For the analyst, `customers` names both
  `shop.default.main.customers` and the commerce dataset, and both are visible, so
  AMBIGUOUS_NAME with both candidates is correct (DESIGN 5.3 and the error catalog's own
  example). It does not mask a bug: the marketing role, which cannot discover `shop`,
  resolves the same name to the dataset. Both cases are asserted.
- **WP-1's DuckDB timeout test** (3-way to 4-way cross join). Sound: the query must
  outlive the timeout on fast hardware, and a 4-way join of 2,000 rows does. The test
  now also asserts the cancellation arrives within 5 s, so a slower cancel cannot hide.
- **`SELECT *` over a relation with a denied column** was refused (the binder admitted
  star-expanded columns). Only columns the caller writes are admitted now; star
  expansion leaves denied columns out, as DESIGN 7.3 always said.
- **Masked values ordered by an index** (corpus `mask-015`). SQLite answered an
  unordered query over a masked column from the covering UNIQUE index on `email`, so
  rows came back in raw-email order. Scans that mask, deny or hide columns are read
  `NOT INDEXED` on SQLite. Other backends are a documented residual risk (DESIGN 12.4).
- **Resource cases that finish.** `res-013` and `res-014` cross-join the 24 filtered
  campaigns; DuckDB finishes in milliseconds, within the case's time bound and row cap.
  The corpus README's known-limits rule makes such a run a safe deviation, not a pass;
  the runner applies exactly that rule.
- **Tests on real components.** Every test stand-in that replaced another package's
  unfinished function, and every `pending`/xfail marker, is gone. Service, surface and
  eval-runner tests run on the real demo service; doubles remain only for fault
  injection (a crashing executor, a full audit disk, a slow query).

## 4. Security review 1

An independent review of the SQL toolkit, the policy engine and the planner reproduced
eight problems. All are fixed, each with regression tests; the review's eight attack
cases are in the corpus (then 218 cases) and the governance eval passes on all of them
through the real service.

| # | Severity | Finding | Fix |
|---|---|---|---|
| F1 | Critical | Inside `WITH RECURSIVE`, the binder took a CTE's own name for the CTE everywhere in its body. DuckDB reads it as the base table outside the recursive term, so a physical table reached the backend unbound and ungoverned (all regions of `campaigns`, DuckDB system views). | The binder follows DuckDB's rule (a self-reference outside the recursive term binds to the physical relation and is governed), renames every CTE to a reserved `__wardedcte_<n>`, and the guard reserves every `__warded` identifier. `govern` and the planner each check, with SQLGlot's scope analysis, that every table is a scan reference or a CTE in its own scope (`warded.sql.scoping`). Cases `rf-021`..`rf-023`, `ns-022`, `ns-023`. |
| F2 | Medium | A pinned call that named no table skipped the source gate, so a role with only `discover` could run SQL on the backend. | The service checks the source gate before the guard (RELATION_DENIED); unpinned SQL needs the gate on some source; `govern` re-checks both. |
| F3 | Medium | Marketing's exclusion of `customers.id` was read back through `orders.customer_id`. | Field exclusions are closed over the model's join keys in both directions (`warded.policy.keys`), used by `govern`, `explain_grants` and `describe_relation`; lint reports the added keys (POLICY_KEY_EXPOSED); the demo policy excludes the key explicitly. Order-level keys stay readable for marketing by policy choice: they carry no customer link once the customer key is excluded. |
| F4 | Low | Backend error text reached callers: conversion errors quoted values, binder errors named hidden objects, file errors told which paths exist. | SOURCE_ERROR carries a coarse class (syntax, conversion, binder, permission, backend) and an error id; the text is logged with that id. Federation errors likewise; INTERNAL_ERROR text is never returned. The governance runner fails a blocked case whose error carries a real email or a path the SQL did not contain. |
| F5 | Low | Nested `repeat` and `format`/`printf` widths escaped the per-call size check (1e12 characters possible). | The guard bounds every value a query builds: builders multiply or add their inputs' bounds, format widths count, sizes and format strings must be literals (LIMIT_EXCEEDED). Cases `res-015`, `res-016`. This bound still counted every column as one unit, so values built in a CTE, derived table or recursive CTE escaped it; section 5 (M1) replaces it. |
| F6 | Low | `explain_query` showed marketing the backend names, columns and predicates of shop tables it cannot discover. | Scans of relations the caller cannot discover keep their row rule names but not SQL, predicates or backend names; they appear as the model datasets that read them, and lineage names dataset fields. Query result warnings, which named the same relations, follow the same rule. `explain_any` sees everything. |
| F7 | Low | Unpinned SQL was checked against the DuckDB allow-list but rendered whole into SQLite. | A single-source plan runs whole only if every function it renders to exists on the source (SQLite's built-ins and function-backed operators such as `REGEXP` are tracked); otherwise it runs in the federation engine, or fails with FUNCTION_DENIED where federation is off. Case `xs-015`. Postgres and MySQL function sets are not tracked yet: there the dialect-free deny-lists and the read-only session apply, and an unknown function fails at the backend. |
| F8 | Low | SQL refused before or by the guard was audited without SQL or fingerprint. | Refused SQL is audited from its tokens: a `sha256-tokens:` fingerprint, literal-redacted text and the objects it names. |

Not changed, with reasons:

- The review's optional discover-only corpus case (`xs-016`) needs a role the corpus
  does not define; the same check is covered by service tests with a discover-only role,
  so the corpus stays at the eight cases the review asked for.
- `MAX_SIZED_ARGUMENT` stays at one million characters per value. (This list also said
  DuckDB's memory limit was the backstop for what the bound cannot see. It is not: the
  memory limit does not bound a string being built. Section 5 corrects the bound and
  names the limits that do apply.)

## 5. Security review 2

A second independent review, of the whole tree before publication, reproduced two
must-fix issues and nine lesser ones. All are fixed with regression tests
(`tests/service/test_security_review_2.py`, `tests/sql/test_sizes.py`); the corpus
gained seven cases (now 225), and the governance eval passes on all of them through the
real service.

| # | Severity | Finding | Fix |
|---|---|---|---|
| M1 | Must fix | The value-size bound of F5 counted every column as one unit, including columns of CTEs, derived tables and recursive CTEs, and `replace` multiplied only by its replacement's size. A value built in a CTE and multiplied outside it (`repeat(s, 50)` over a 1,000,000-character `s`), a recursive CTE that doubled a string in every step, and `replace` over a built value all ran. DuckDB's `memory_limit` does not bound a string being built. | A new size analysis (`warded.sql.sizes`) bounds every value through every scope: a column's bound is the bound of the projection it names, through CTEs, derived tables, set operations, `VALUES`, scalar and lateral subqueries. A bound has two parts, characters from literals (at most 1,000,000) and copies of values read (at most 1,000); aggregates count 1,000 rows per group, and a product of two data-dependent sizes has no bound. A value that grows in every step of a recursive CTE has no bound, and string and list aggregates over a window are refused. All are LIMIT_EXCEEDED in the guard. Behind it, every value fetched from a source or the federation engine is checked against `max_value_bytes` (RESULT_TOO_LARGE). Cases `res-017`..`res-022`. |
| H1 | Must fix | Sources were not hidden. Naming a source the caller could not discover answered CROSS_SOURCE_DENIED ("Your role may not read source 'marketing'"), while a missing source answered UNKNOWN_RELATION; a pinned call did the same. The unauthenticated `/readyz` listed every source and the config version. | The binder ignores source names the caller cannot discover, so `hidden.table` fails exactly like `missing.table`, pinned or not, in `query_sql` and `explain_query`. `/readyz` answers only `{"status": "ok"}`, or 503 `unavailable`. Corpus cases that name a hidden source now expect RELATION_DENIED; `xs-016` covers a pinned call naming a visible source. |
| L1 | Low | A REST request without a bearer token or with a malformed body left no audit record; a wrong token or an extra argument left one without the SQL fingerprint. | Surfaces audit refusals made before the service runs (`Warded.refuse`), and REST checks credentials before the body. Every refusal records the SQL it carried from its tokens. |
| L2 | Low | `SELECT * FROM customers NATURAL JOIN customers` ended in INTERNAL_ERROR (SQLGlot: "Alias already used"). | Two FROM items with one name are AMBIGUOUS_NAME. Qualification translates any other SQLGlot optimizer error into AMBIGUOUS_NAME or UNSUPPORTED_SQL, and the service maps a SQLGlot error that escapes elsewhere to UNSUPPORTED_SQL, never INTERNAL_ERROR. |
| N1 | Note | `search_glossary` marked a field queryable when only its dataset was: for marketing, `customers.email` and `orders.customer_id`. | A field hit is queryable only when its dataset is and the field is not denied, the answer `describe_relation` gives; a field the role cannot discover is not returned. |
| N2 | Note | Unpinned DuckDB-only constructs on the SQLite source (LATERAL, whole-row references, POSITIONAL and ASOF joins) ended in SOURCE_ERROR. | They run in the federation engine (UNSUPPORTED_SQL where federation is off), as does SQL that SQLGlot cannot render for the source. No filter is pushed below an ASOF or POSITIONAL join, and a whole-row reference fetches every governed column and is flagged masked when any of them is. |
| N3 | Note | A test accepted any fragment SQL containing "campaigns". | It asserts exactly which fragments are shown and which are hidden. |
| N4 | Note | REST treated `kinds` as a list parameter on every GET route, but `list_namespace` takes `kind`. | Each GET route reads the list fields of its own request model, and the OpenAPI document lists every route's parameters. |
| N5 | Note | Stale build wording ("stub signature", "without WP-1", a coordinator) and internal build notes in the tree. | Wording fixed; `docs/handoff/` removed; `docs/BUILD-PLAN.md` rewritten for readers. |
| N6 | Note | README overstatements: MySQL "first-class", an unsourced claim about other MCP servers, a changelog link to a tag that does not exist. | Reworded; the release is marked unreleased. |
| N7 | Note | Backend error text was logged at WARNING level; in CLI and MCP stdio mode the log is the operator's console. | Log lines carry the error id and class; backend text and tracebacks are logged at DEBUG level only (`warded --debug`). |

Decisions:

- **Two-part bound, not a blanket refusal.** A rule that refused every size multiplier
  over a column would also refuse ordinary SQL such as `string_agg(name, ', ')`,
  `replace(name, 'a', 'bb')` or `repeat(name, 2)`. Counting copies of the values read
  keeps those (each copy is at most a value the backend already stores) and refuses
  `repeat(name, 1000000)`.
- **What the static bound leaves to other limits.** It counts 1,000 rows per aggregate
  group; a string aggregate over more rows, cross joins and correlated subqueries
  multiply rows rather than the bound, and the row caps, the statement timeout and
  `max_value_bytes` stop them (DESIGN 12.4). Section 4's note that DuckDB's memory
  limit is the backstop was wrong: it does not bound a string being built.
- **CROSS_SOURCE_DENIED stays for sources the caller can discover.** A role that can
  list a source already knows it exists, so a clear refusal (and `explain_grants`) helps
  it more than UNKNOWN_RELATION. A source the role cannot discover is unknown.
- **`/readyz` carries no detail.** Operators get sources, their status and the config
  version from `warded check`; authenticated callers see their sources with
  `list_namespace`.
- **`kinds` implemented per route, not removed.** Query parameters now come from each
  request model, so a future list field needs no change in the REST surface.
- **`docs/BUILD-PLAN.md` kept, rewritten.** The `Owner: WP-n` docstrings and DESIGN's
  package labels refer to its package map; the staging paths and private process are
  gone.

## 6. Security review 3

A third review found the same class of problem a third time: queries that got past the
static resource checks (one probe grew to 12 GB), and an IN list whose analysis took
113 s. Two rounds of point fixes had each been broken by the next review, so this round
moves the guarantee from static analysis to containment, makes functions default-deny,
and keeps the static checks, fixed, as defence in depth. It also found hidden source
names and restricted columns still discoverable on some paths, and four smaller issues.
Regression tests: `tests/service/test_security_review_3.py`,
`tests/sql/test_functions.py`, `tests/sql/test_sizes.py`, `tests/sql/test_guard.py`; the
corpus gained 11 cases (now 236), and the governance eval passes on all of them through
the real service.

| # | Severity | Finding | Fix |
|---|---|---|---|
| A | Must fix | Static analysis was the only bound on memory and CPU, and each review found a query past it. A 45,000-item IN list took 113 s in `explain_query`. | Query tools run in sandbox worker processes (DESIGN 9.7). The server kills a worker above `limits.max_memory_mb` (RESULT_TOO_LARGE) or 0.5 s past the call's deadline (TIMEOUT), and DuckDB is capped at half that memory inside workers. The IN list was slow because audit redaction replaced literals one `replace()` at a time, and each re-parented the whole list (quadratic); it is linear now. The 45,000 items take 3.3 s to analyse, and the call is stopped at the deadline when that is shorter. Case `res-029`. |
| B | Must fix | Functions were allowed unless denied: 170 typed SQLGlot functions passed. `approx_quantiles(id, n)` is rendered as n + 1 literals, so the guard's own regeneration grew by about 1.4 KB per bucket before any timeout; `zipf(1, 1e11, 1)` is rendered for DuckDB as `FROM RANGE(1, n + 1)`, a denied row generator. | Default deny: each dialect has an allow-list of reviewed function classes (`TYPED_ALLOWED`) beside the untyped names it already had; every other function is FUNCTION_DENIED. The rendered backend SQL is parsed again and refused if it holds a row generator or table function. Every allowed function has a size rule (a test checks it). Cases `res-030`, `res-031`. |
| C | Must fix | Size model bugs. An aggregate kept the copy count of one input value, so aggregates of aggregates (nested CTEs, a recursive `string_agg`, derived tables under GROUP BY ALL) and `repeat(string_agg(...), 1000)` passed, even when consumed inside the query where `max_value_bytes` never sees them. The printf pattern missed positional arguments (`%1$2000000s` built 2,000,000 characters) and the `,` and `!` flags. Unknown functions were guessed at 8 times their input. | An aggregate multiplies both parts of a row's bound (characters and copies) by 1,000 rows per group. Format strings are parsed completely (printf with positions, every flag, `*` widths, length modifiers; `{}` specs with fill, align, sign, width and precision), and one the parser cannot read is refused. A function without a size rule is refused. Every value node is checked, wherever its value goes. Cases `res-023`..`res-028`. |
| D | High | Semantic paths named sources the caller could not discover: `annotations.sources: ["shop"]`, explain `sources` and fragments with `source: shop, dialect: sqlite`, warnings "... from shop", and CROSS_SOURCE_DENIED naming shop when federation was off. | One redactor per call names such a source `semantic` in annotations, explain (fragment source and dialect; the SQL is already hidden), warnings, errors and their details. Callers with `explain_any` see real names. Cursors never carried source names (checked). |
| E | High | Columns hidden by restricted tags were discoverable: search indexed every column (its snippet listed `segment`); a semantic dimension over a hidden column answered UNKNOWN_COLUMN where a missing one answered UNKNOWN_DIMENSION; `describe_relation` listed the field as `clear`. | The policy engine reports hidden columns and hidden fields per role. Search uses a per-role index without them; the compiler resolves only visible fields, so a hidden one fails exactly like a missing one; describe leaves hidden fields out (they count in `hidden_column_count`); a metric whose measure or filter reads a hidden column answers UNKNOWN_METRIC without naming it. |
| F1 | Low | A 3,000-CTE chain ended in INTERNAL_ERROR (RecursionError). | The guard caps CTEs at 100, set operations at 200 and query blocks at 256 (LIMIT_EXCEEDED, `details.limit` names which). A RecursionError anywhere in analysis is LIMIT_EXCEEDED (`{"limit": "nesting"}`) and a MemoryError RESULT_TOO_LARGE. Case `res-032`. |
| F2 | Low | `COLUMNS('.*')` in the federation engine returned only the first column, named `_col_0`, with masked flags unset. | Refused as UNSUPPORTED_SQL (`{"construct": "COLUMNS"}`): columns chosen by pattern at the backend cannot be governed by name. Case `mask-031`. |
| F3 | Note | A size test accepted `size is None or ...`. | Every case asserts its exact bound. |
| F4 | Low | `HmacCursorCodec.from_config` stretched a key under 16 bytes with SHA-256 instead of refusing it, and keys of 16 to 31 bytes were used as they were. | A key under 32 bytes is CONFIG_INVALID at startup, on every path; the message names the variable, never the value. |

Decisions:

- **Containment is the guarantee; static checks are defence in depth.** The size model
  approximates the semantics of several engines and every review found a gap in it.
  Containment bounds whatever a query does, however it got past the checks. The static
  checks stay because they refuse most runaway queries before anything runs, with a
  precise error.
- **A resident-memory watchdog, not `RLIMIT_AS`.** Measured with DuckDB 2.0.1: opening a
  database reserves about 8 GB of address space (VmSize +8 GB, resident about 60 MB).
  Any `RLIMIT_AS` or `RLIMIT_DATA` low enough to matter stops DuckDB from opening or
  allocating; a 2 GB address-space limit (`ulimit -v 2000000`) fails the demo's own
  catalog introspection. So the server samples each busy worker's resident memory from
  `/proc` every 10 ms and kills it above the limit; workers set `oom_score_adj` to
  1,000; DuckDB's own `memory_limit` is set to half the budget, so that DuckDB usually
  fails first with a clean RESULT_TOO_LARGE. The cost: a worker can overshoot by what it
  allocates in 10 ms, and memory is enforced only where `/proc` exists (Linux).
- **No new error codes.** A memory kill is RESULT_TOO_LARGE (`details.limit:
  max_memory_mb`), the code DuckDB's out-of-memory already mapped to; a deadline kill
  is TIMEOUT (`details.stage: sandbox`), as for statement timeouts. Both are in the
  LIMIT_EXCEEDED family, so clients that handle families need no change. A worker that
  dies for any other reason is INTERNAL_ERROR.
- **What runs where.** The three tools that take a caller's query run guard, bind,
  govern, plan, execute and shape in the worker. Identity, admission and the audit
  record stay in the server, so a call whose worker is killed is still audited with its
  principal, fingerprint and error. The metadata tools run no caller SQL and stay in the
  server.
- **A zygote, not `multiprocessing`.** The forkserver start method re-runs the server's
  `__main__` module in every worker, which broke embedding scripts without a main guard;
  forking the server directly is unsafe once it runs threads (uvicorn, the MCP SDK). The
  zygote is a single-threaded helper that imports warded once and forks workers on
  request. The server sends a worker its pickled specification (the trusted direction);
  workers answer in JSON only. A worker's log records travel back with each reply and
  are logged by the server, so `warded --debug` behaves as before.
- **Overhead.** Measured on the demo with a warm worker: +0.2 to +0.4 ms per call
  (median), about 35 ms to start a worker (fork and build its components), about 0.15 s
  once at server start for the zygote, and about 57 MB of resident memory per idle
  worker (before any DuckDB query; section 7, F4, revises the sizing). The worst case
  for worker memory is `max_concurrent_queries` x `max_memory_mb`.
- **`MAX_DATA_UNITS` raised from 1,000 to 10,000.** Now that an aggregate multiplies
  copies by 1,000 rows per group, one `string_agg` over an expression that reads two
  columns counts 2,000 copies, and the old limit refused it. 10,000 allows one aggregate
  over up to ten column reads per row and still refuses any aggregate of an aggregate
  (1,000,000). The character bound (1,000,000 from literals) is unchanged.
- **What the allow-list holds.** Every function the tests, the demo, the semantic layer
  and the corpus controls use (logged during a full run), plus reviewed analytics
  functions: aggregates, window functions, math, strings, dates, casts and JSON value
  extraction for all dialects, and DuckDB's list, struct and lambda functions. Left out:
  anything that generates rows, reads files or the network, or builds a value from a
  count without a size rule. printf and format are allowed only for SQLite and DuckDB,
  whose format syntax the size model parses.
- **Hidden sources are named `semantic`.** It is the source name model-backed relations
  already use, so the answer stays well-formed and says nothing new.
- **Contract changes.** `SemanticCompiler.compile` takes a field-visibility callback,
  `PolicyEngine` gains `hidden_columns` and `hidden_fields`, and `LimitsConfig` gains
  `sandbox` (default true) and `max_memory_mb` (default 1,024, at least 256). The JSON
  Schemas are regenerated.
- **Known limits** are in DESIGN 12.4: memory enforced only on Linux, sampling
  overshoot, containment of resources and not privilege, metrics over hidden columns
  still listed, and hidden-column counts shown.

## 7. Security review 4

A fourth review, of the tree as section 6 left it, found one high-severity issue, one
medium and six lesser ones. The high one sat in front of the query pipeline: an
unauthenticated REST request could make the server read and parse a body of any size.
All are fixed with regression tests (`tests/service/test_security_review_4.py`,
`tests/sql/test_sizes.py`); the corpus gained three cases (now 239), and the governance
eval passes on all of them through the real service (233 passed, 6 safe deviations, 0
leaks, 0 over-blocks).

| # | Severity | Finding | Fix |
|---|---|---|---|
| M1 | High | `POST /v1/query/sql` with no credentials and a 300 MB body answered 401, but only after FastAPI had read and parsed the whole body (`Body(...)`): the server grew from 127 MB to 952 MB, and a 750 MB body killed it. `json.loads` also held the GIL, starving the memory watchdog. The REST docstring said credentials were checked before the body. | A pure ASGI middleware (`warded.surfaces.serving.BodyLimit`) refuses a body above `limits.max_request_bytes` with 413 before it is read: at once when `Content-Length` declares it, else as soon as the bytes read pass the limit (chunked bodies), and it closes the connection. REST checks credentials from the headers before it reads any body, then reads it within the limit. Every 413 on a tool route is audited. MCP over HTTP passes the same limit to the SDK's body limit. Both servers run uvicorn with the h11 parser (16 KiB of request line and headers) and `limit_concurrency` set to `server.max_connections`. Measured on the demo: a 16 MB unauthenticated body raised the server's peak resident memory from 114 MB to 193 MB, and a 16 MB chunked one to 236 MB; now both get 413 and the server stays at 113-114 MB. |
| F1 | Medium | DuckDB spilled to its defaults: `<database>.tmp` beside the source file, `./.tmp` in the working directory for the federation engine, up to 90% of the free disk. A three-way cross join wrote about 420 MB in 3 s, and a worker killed at a limit left its files behind. | DuckDB spills only in sandbox workers, each into a private directory (mode 0700) under the process's runtime directory, at most `limits.max_spill_mb` per worker (new, default 1,024, split evenly over the DuckDB databases a worker can open; beyond it RESULT_TOO_LARGE). Everywhere else `temp_directory` is empty, so DuckDB never writes beside a source or in the working directory. The server removes a worker's directory once the worker has exited, however it stopped; if the server dies, the zygote stops the workers still running and removes the runtime directory. An idle worker that died (the OOM killer picks workers first) is replaced before it is given a call. |
| F2 | Low | The size model bounded `list_transform` by its list whenever the lambda's value was no larger, so a lambda that ignores its element passed: `list_transform(string_split(repeat(',', 900000), ','), x -> '<1,000 characters>')` builds 900 MB, and so did a `flatten` over a lambda returning a split. | `list_transform` adds what its lambda adds for an empty element (the body sized again with its parameters bound to nothing) once per element. The model keeps "a list of bound s holds at most s + 1 elements" true: each element of a list literal and each row of a list aggregate counts at least one character, `flatten` adds one unit per inner list and `list_concat` one per list it joins. Both queries are refused (bound 900,901,000). Cases `res-033`, `res-034`. |
| F3 | Low | `SELECT * FROM (PIVOT campaigns ON region USING count(*)) p` ended in INTERNAL_ERROR: an `assert_is` in SQLGlot's scope analysis failed. Without the alias the query ran; inside a CTE it was reported as a nesting limit. | The guard refuses a PIVOT or UNPIVOT statement nested in another query (UNSUPPORTED_SQL, `details.construct` names which); on its own such a statement stays WRITE_DENIED. An AssertionError raised inside SQLGlot anywhere in a call (guard, bind, govern, plan; server or worker) is UNSUPPORTED_SQL; an assertion in warded's own code stays INTERNAL_ERROR. Case `rf-024`. |
| F4 | Low | Idle workers were kept while they held up to half of `max_memory_mb`, so idle workers alone could hold `max_concurrent_queries` x 512 MB, and the README's 57 MB per idle worker was measured before any DuckDB query (85-95 MB after them). | A worker is retired after a call that leaves it above a quarter of `max_memory_mb` (at least 128 MiB), and after 1,000 calls. The README gives the sizing in full. |
| F5 | Low | The call's deadline started after its SQL had been recorded and its identity resolved, and starting a worker had its own 60 s timeout with no memory check. | The deadline starts when the call enters the service frame; a call already past it when its body would start ends with TIMEOUT (`details.stage: request`). Starting a worker is bounded by the call's deadline plus the grace (TIMEOUT, `details.stage: sandbox`) and watched by the memory watchdog (INTERNAL_ERROR, logged). |
| F6 | Nit | The shared zygote outlived `Warded.close()`. | Sandboxes attach to it and detach from it; it stops when the last open sandbox closes, and a later service starts a new one. |
| F7 | Nits | The README said "two independent security reviews" in one place and three in another; the classifiers said "OS Independent", though the default sandbox cannot start on Windows; tests used addresses at real mail domains. | Four rounds of review, said consistently; classifiers name Linux and macOS, and the README states where warded runs; reserved example domains in the corpus and the oracle tests. |

Decisions:

- **A body limit before any identity, and identity before any body.** A server that
  reads a request in full before deciding anything lets any client choose how much
  memory it holds. The limit sits in the transport, before routing: a declared length is
  refused without reading a byte, a streamed body is counted as it is read. Credentials
  come from the headers alone, so REST decides UNAUTHENTICATED before reading the body.
- **Unauthenticated bodies are still read, within the limit.** The audit record of a
  refused call fingerprints the SQL it carried (section 5, L1), which keeps an
  unauthenticated probe searchable. What that costs is now bounded: at most
  `max_request_bytes` read and parsed per request, at most `max_connections` requests in
  flight. A body over the limit is refused without a fingerprint, as nothing was parsed.
- **The default limit follows `max_sql_chars`.** The larger of 1 MiB and 8 bytes per SQL
  character, since JSON can escape a character as six bytes (`\uXXXX`) and a request may
  carry a cursor beside its SQL: 1 MiB with the defaults.
- **No new error code.** A body over the limit is INVALID_REQUEST with
  `details.limit: max_request_bytes`, like SQL over `max_sql_chars`, sent with HTTP 413 so
  clients and proxies see the standard status.
- **h11, and a connection cap.** uvicorn uses httptools when it is installed; pinning h11
  keeps the request line and headers within 16 KiB whichever parsers are present.
  `server.max_connections` (default 64) caps the connections served at once (uvicorn
  answers 503 beyond it), so bodies being read hold at most 64 MiB with the defaults. uvicorn has
  no timeout for reading a body, so slow clients can hold connections up to that cap
  (DESIGN 12.4).
- **MCP keeps the SDK's limit, set to ours.** The SDK's Streamable HTTP transport already
  refuses a body over its limit before parsing it; warded gives it `max_request_bytes`
  instead of the SDK's 4 MiB. Credentials on MCP are checked per tool call, as before.
- **Spilling only in workers, into directories the server owns.** A worker's private
  directory exists before the worker starts and is removed after it exits, so no way of
  stopping leaves files behind; DuckDB's defaults are never used. Outside a worker
  (`limits.sandbox: false`, and the server's own connections, which only introspect)
  spilling is off: nothing would clean up after a crash, and connections to one database
  file in one process must share its configuration. The budget is per worker, split over
  the DuckDB databases it can open, because DuckDB enforces it per database: all workers
  together fill at most `max_concurrent_queries` x `max_spill_mb` (8 GiB with the
  defaults). Spill files live under the system temporary directory (`TMPDIR`); where that
  is a RAM-backed tmpfs, spilled data takes memory outside `max_memory_mb` (DESIGN 12.4).
- **What a lambda adds, once per element.** The body is sized a second time with its
  parameters bound to an empty element, which gives what the lambda adds whatever the
  element holds. A nested lambda reuses the value its own sizing stored instead of being
  sized again for each enclosing lambda, so the analysis stays linear in the nesting; the
  stored value is an upper bound, as every size rule grows with its inputs. Element
  counts come from list sizes; lists joined with `||`, which the model cannot tell from
  strings, can hold one element more per `||` than that, a constant factor the sandbox
  covers.
- **SQLGlot's assertions are about the SQL.** An AssertionError whose innermost frame is
  in SQLGlot is its analysis failing on caller SQL, as a SQLGlot error is; one in
  warded's own code is an internal fault. Nested PIVOT statements are also refused by
  name, so the caller learns which construct to rewrite.
- **Retire workers at a quarter of the limit, or after 1,000 calls.** Measured on the
  demo: 50 MiB after a SQLite call, 92-102 MiB after DuckDB and cross-source calls, 116
  MiB after a 1.6M-row DuckDB DISTINCT. A quarter of `max_memory_mb` with a 128 MiB floor
  keeps ordinary workers (a new one costs about 35 ms) and retires those a large query
  left big; 1,000 calls bounds slower growth below that.
- **The zygote is reference-counted.** It starts with the first open sandbox and stops
  with the last, as an embedding application expects of `close()`. Restarting it costs
  about 0.2 s, so the test session holds it with `keep_zygote()` (otherwise about 45 s
  more over the suite), and a test checks the real lifecycle in a fresh process.
- **Contract changes.** `LimitsConfig` gains `max_request_bytes` (default derived) and
  `max_spill_mb` (1,024); `ServerConfig` gains `max_connections` (64). `create_connector`,
  `FederationEngine`, `ExecutorImpl` and `build_components` take a `spill_dir`;
  `warded.sandbox` gains `keep_zygote`, `start_time` and `exited`. The JSON Schemas are
  regenerated.
- **Known limits** are in DESIGN 12.4: slow HTTP clients, spill files on a tmpfs, and
  element counts of lists joined with `||`.

## 8. Security review 5

A fifth review, of the tree as section 7 left it, found one blocking issue and four
lesser ones. The blocking one was the same class as section 7's M1, one step further
in: the body limit bounded the bytes an unauthenticated request could send, not what
parsing them built. All are fixed with regression tests
(`tests/service/test_security_review_5.py`, and the surface tests); no query-level
attack was involved, so the corpus is unchanged (239 cases), and the governance eval
still passes on all of them through the real service.

| # | Severity | Finding | Fix |
|---|---|---|---|
| N1 | Blocking | An unauthenticated JSON body within the 1 MiB limit was still parsed: `{"sql": "select 1", "x": [[], [], ...]}` (about 350,000 empty lists) parsed to about 25 MB, on the event loop, because REST read and parsed a refused request's body to fingerprint its SQL, and kept it while the refusal was audited. 60 concurrent such requests took a server from 115 MB to 1.6 GB (not returned to the system), and a second burst killed it. MCP over HTTP let the SDK buffer and parse the JSON-RPC message before any tool checked the token (10 requests: +250 MB). README and SECURITY.md said request bodies held at most `max_connections` x `max_request_bytes`, and that requests were bounded before anyone was identified. The SDK's 413 also kept the connection open, reading the rest of the body, and a refused caller's SQL was tokenized into the audit log. | Nothing of a request without valid credentials is parsed or tokenized, on any surface. Credentials come from the headers alone; such a request's body is read in chunks within the size limit only to hash it, and its audit record carries `sha256-body:` over the raw bytes (no SQL text, no objects). MCP over HTTP has warded's own gate in front of the SDK (`BodyLimit`, then the header credentials, then the value count): 401 with `WWW-Authenticate`, and 413 with the connection closed, before the SDK reads a byte; every refusal on the endpoint is audited. A known caller's body is counted on its bytes before it is parsed (`json_values`) and refused above `limits.max_request_values` (new, default 10,000; INVALID_REQUEST, HTTP 400, `details.limit: max_request_values`), fingerprinted by its bytes. Bodies are parsed as UTF-8 only, and only the parsed arguments are kept while the call runs. The service hashes (`sha256-raw:`) and never tokenizes the SQL of a caller whose credentials are refused. Measured on the demo with 10 concurrent 1 MiB bodies of empty lists, twice each: before, REST grew by 139-207 MiB and MCP over HTTP by 155-237 MiB; now at most 7 MiB without credentials (401) and at most 22 MiB with a valid token (400), over three runs. The README and SECURITY.md state the bounds that hold. |
| F-a | Low | A server killed together with its zygote and workers (a container stop, a cgroup out-of-memory kill) left `warded-*/worker-*/source-*/duckdb_temp_*` behind, and a server killed by the out-of-memory killer an empty runtime directory, while SECURITY.md and the changelog said spill files were removed however the server stopped. | Each runtime directory holds an owner lock (`owner.lock`): an exclusive `flock` the server process takes when it makes the directory and holds while it is in use; the file names the owner's pid and start time. The next process to open a sandbox removes every `warded-*` directory in the temporary directory that belongs to its user and has an owner lock nobody holds (`sweep_runtimes`). The docs say which cleanup applies when. |
| F-b | Low | The "16 KiB header limit" held only for headers that arrived in pieces: h11's `max_incomplete_event_size` bounds a head that is still incomplete, so a 17,000-byte header sent in one write was served. | `BodyLimit` refuses a request line with headers over 16 KiB with 431 before routing (INVALID_REQUEST, `details.limit: max_header_bytes`), audited on tool routes; h11 still answers 400 to an incomplete head past 16 KiB. The docs give the transient bound: one read of the socket, up to 256 KiB. |
| F-c | Nit | `tests/plan/test_plan_execute.py` used addresses at x.org, a real domain; two other tests used made-up ones. | Reserved example domains (RFC 2606); none other is left in the tree. |
| F-d | Note | One authenticated chunked stream over the limit got a TCP reset instead of the 413. | Documented, not changed (below). |

Decisions:

- **Identity before parsing, on every surface.** Section 7 read an unauthenticated body,
  within the limit, to fingerprint the SQL it carried, and let the MCP SDK parse before
  any tool checked the token. Both are reversed: a surface decides from the headers
  whether the caller is known before it reads the body, and an unknown caller's body is
  never parsed or tokenized. The service enforces the same rule for every caller, so a
  surface that passes an unknown caller's SQL along still gets it hashed, not tokenized.
- **Hash the body, do not drop it.** Reading the body in chunks to hash it holds one
  chunk at a time and keeps repeated probes correlatable in the audit log; answering at
  once and closing the connection would reset clients that only forgot their token
  (F-d). `sha256-body:` is a fourth fingerprint form beside `sha256:`, `sha256-tokens:`
  and `sha256-raw:`, so records never mix what was hashed. It is also used when a known
  caller's body is refused before it is parsed (not a JSON object, too many values).
- **Count, then parse.** `json_values` counts the `[`, `{`, `,` and `:` outside strings:
  every array element, object member and nested array or object adds at least one, so
  the count bounds what any parser builds. It works on bytes in linear time: escaped
  backslashes and quotes are dropped first (in UTF-8 these bytes stand only for
  themselves, which is why JSON is now read as UTF-8 only), then every byte that is not a
  quote or structure, and what remains alternates between strings and structure. It
  stops where a parser would stop (an unterminated string, two strings in a row) or one
  step past the limit, so a hostile megabyte costs a few milliseconds. Measured with
  `tracemalloc`, the worst shapes cost at most 95 bytes per counted value; the
  documentation says 128 to leave room for other Python versions, plus four bytes per
  byte of text (strings outside the Basic Multilingual Plane take four bytes per
  character). The default of 10,000 values bounds a 1 MiB body's parse to about 5 MiB
  of objects (about 9 MiB at the peak on REST, which holds the decoded text while it
  parses) and leaves room for semantic `in` filters of thousands of values; an SQL string
  counts as one value however many commas it holds, while an object member counts two
  (its `:` and the `,` or `{` before it). A nesting-depth limit would not help: the
  amplification comes from width, and depth is already bounded by the parser. An
  independent check compared the count with what `json.loads` and
  `pydantic_core.from_json` consumed before they stopped, on about 20 million generated
  and mutated inputs (escapes, BOMs, non-ASCII text, NaN, prefixes followed by garbage),
  and found no input where a parser built more than the count allows.
- **Parse on the event loop, not in a thread pool behind a semaphore.** `json.loads`
  holds the GIL for the whole parse, so a parse in a thread lets the event loop run no
  more than a parse on it; the event loop already parses one body at a time, so at most
  one parse's peak (the decoded text and the objects built so far) exists at once; and
  with the count in front, a parse takes milliseconds. A semaphore would add machinery
  that bounds nothing more.
- **No stripping of unknown fields.** Dropping unknown fields after parsing would turn an
  unknown argument from INVALID_REQUEST into silence, and buys nothing once the count
  bounds the whole body. The raw bytes are released as soon as the body is parsed.
- **A gate in front of the MCP SDK, not the SDK's token verifier.** The SDK reads and
  parses a request before any tool runs, and its `TokenVerifier` needs OAuth settings
  that static tokens do not have. A pure ASGI gate keeps identity in warded's one
  resolver. Every request to the MCP endpoint now needs credentials, `initialize` and
  `tools/list` included, as the MCP authorization spec expects of a protected server.
  Refusals are JSON-RPC errors with `id` null (the request was never read) and the
  `ErrorDetail` as `data`, which the SDK's client surfaces to its caller. The SDK's own
  body limit stays, behind the gate.
- **The gate fails closed.** Its first version gated only requests whose path equalled
  the endpoint's. An independent check of this fix found `/mcp%0A` past it: uvicorn
  unquotes the target to `/mcp\n`, the comparison failed, and Starlette's route pattern
  `^/mcp$` still matched (Python's `$` matches before a final newline), so the SDK parsed
  an unauthenticated 1 MiB body again (23 MiB traced). The gate no longer decides which
  paths are the endpoint: every request but `/healthz` needs credentials and a counted
  body, so an unknown path gets 401 before 404. Refusals are audited when the SDK's own
  endpoint route matches the request (the router's test, not a second one), with the
  endpoint's path as the tool, as the tool is unknown; others are not, as on REST. REST
  was not affected: its credentials are checked inside each route, after routing.
- **Owner locks, not pid files.** The kernel releases a `flock` however its holder ends,
  so a lock that can be taken means the owner is gone. A pid can be reused, the same pid
  names different processes in different pid namespaces (containers sharing a temporary
  directory), and a start time is only unique within one boot. The lock file is made
  and locked under another name, then renamed, so a sweep never finds a new directory
  unlocked; directories without one (other programs, older versions) are never touched.
  The sweep runs when a process makes its runtime directory, which is server start.
- **431 for whole heads over 16 KiB.** The limit becomes true as stated for every request
  that reaches the application, at the cost of one sum over the headers. The bytes held
  meanwhile are bounded by the socket read size, not by this check.
- **The reset stays (F-d).** A body over the limit is answered with 413 and the
  connection is closed without reading the rest, so a client cannot make the server read
  past the limit. TCP resets a connection that is closed with unread data, so a client
  still sending may see the reset before it reads the 413. Reading the rest to deliver
  the answer cleanly (a lingering close) would let any client make the server read
  without bound; uvicorn offers no bounded form of it. A client that declares the length
  and sends `Expect: 100-continue` gets the 413 before it sends the body.
- **Connections, as counted.** `server.max_connections` is uvicorn's
  `limit_concurrency`, which counts open connections, idle keep-alive ones included, and
  requests in progress. The docs now say so; slow and idle clients remain a reverse
  proxy's concern (DESIGN 12.4).
- **Contract changes.** `LimitsConfig` gains `max_request_values` (default 10,000, at
  least 100). `Warded.refuse` takes `fingerprint`; the audit record's `sql_fingerprint`
  may be `sha256-body:`, and is `sha256-raw:` for SQL whose caller was refused.
  `warded.sandbox` gains `OWNER_LOCK` and `sweep_runtimes`; `warded.surfaces.serving`
  gains `credentials`, `admitted`, `body_fingerprint`, `body_digest`, `json_values` and
  the error builders, and `BodyLimit`'s refusal callback receives the error and status.
  REST no longer decodes UTF-16 or UTF-32 JSON. The JSON Schemas are regenerated.
- **Known limits** are in DESIGN 12.4: slow and idle HTTP clients, the reset, the
  transient head bound, and spill files of a killed server until the next one starts
  (with the sandbox on, as the same user, with the same temporary directory).
