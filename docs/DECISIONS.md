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
