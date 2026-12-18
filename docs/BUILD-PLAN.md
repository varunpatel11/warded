# warded: build plan

Seven work packages (WP-1 to WP-7) that seven builders run **in parallel**, then one
integration step. Read [DESIGN.md](DESIGN.md) first; every interface named here is
already written in the skeleton.

## 0. Rules for every builder

1. **Frozen contracts.** These files are frozen during the parallel phase:
   `src/warded/{__init__,types,errors,context,results,contracts,ir,interfaces,schemas}.py`,
   `src/warded/config/{__init__,models,loader}.py`, `src/warded/audit/{__init__,events}.py`,
   `tests/conftest.py`, `tests/tests_paths.py`, `tests/support/*`, `tests/contracts/*`,
   `docs/DESIGN.md`, `docs/schemas/*`, `scripts/gen_schemas.py`, `pyproject.toml`, `uv.lock`,
   `.github/workflows/ci.yml`, `README.md`, `LICENSE`, `demo/{warded,sources,policies}.yaml`,
   `demo/models/*`. Need a change? Write a **contract change request** (section 10) and
   keep building against the current contract.
2. **Own only your files.** Each package lists the files it owns and the files it must
   not touch. Two packages never edit the same file.
3. **Signatures are the spec.** Keep every public name, parameter and return type in
   your stubs. Docstrings in the stubs are requirements, not suggestions.
4. **Acceptance tests come pre-written** with `@pytest.mark.pending("WP-n")`: they pass
   while your stub raises `NotImplementedError` and fail on any other error. Remove the
   marker from a test as soon as it passes (strict xfail turns an unmarked pass into a
   failure). You may add tests in your folders; never weaken an existing assertion
   without a contract change request.
5. **Test against fakes, not each other.** Use `tests/support/demo_catalog.py`
   (`FakeCatalog`, `demo_relations()`) and hand-built IR objects. You may add private
   test shims in your own test folder for not-yet-built neighbours.
6. **Errors**: raise only `WardedError` with a code from `warded.errors`; let unexpected
   exceptions propagate (the service maps them to INTERNAL_ERROR).
7. **Done means**: your pending markers are gone and those tests pass; `uv run ruff check`,
   `uv run ruff format --check`, `uv run mypy` and `uv run pytest -q` are green; no file
   outside your ownership changed; a handoff note (section 9) lists what you built,
   what you deferred and any contract change request.
8. **Keep it light**: no Docker builds, no large downloads; the demo databases are a few
   MB and build in seconds.

## 1. Inputs from staging (moved in by the integrator before the builders start)

Verified assets exist in a staging folder outside the repository (`<staging>/`). The integrator copies them into the
repo first (WP-7 then owns them):

| Staging path | Repo path | Notes |
|---|---|---|
| `demo/generate.py` | `demo/generate.py` | deterministic generator (seed 20250101); writes `demo/data/shop.sqlite` and `demo/data/marketing.duckdb` (gitignored) |
| `demo/verify.py`, `demo/build_expected.py` | same under `demo/` | reference SQL checker and case builder |
| `demo/expected/semantic_cases.yaml` | `demo/expected/semantic_cases.yaml` | 20 verified cases; **c06 must be regenerated** (below) |
| `demo/README.md` | merge into `demo/README.md` | data dictionary section; keep the walkthrough |
| `attacks/attacks.yaml` | `evals/governance/attacks.yaml` | 210 cases: 121 blocked, 89 allowed |
| `attacks/validate_corpus.py`, `attacks/README.md` | `evals/governance/` | corpus validator and runner contract |
| `evals_bird/bird_runner.py`, `baseline_predictors.py`, `README.md` | `evals/bird/` | set `BIRD_EVAL_PROJECT` default to `warded` (cache `~/.cache/warded/bird-minidev`) |
| `evals_bird/tests/test_runner.py` | `tests/evals/bird/test_bird_runner.py` | 17 offline tests; adjust the import path |

Facts the design already adopts from these assets:

- Demo schema: shop (`customers` with `region`, `products` with `unit_cost`, `orders`,
  `order_items`) and marketing (`campaigns`, `ad_spend_daily`, `attributed_orders`).
- Policy: analyst sees `customers.email` **fully redacted** (`***`, no prefix or
  domain) and cannot read `products.unit_cost` in SQL; marketing's `region = 'EMEA'`
  rule covers `campaigns` and propagates to `ad_spend_daily` and `attributed_orders`
  via `campaign_id` (and to shop `customers` -> `orders` -> `order_items` for metrics);
  marketing has no raw shop access, only semantic metrics; admin sees everything.
- Error families: the corpus families are error families in `warded.errors` (DESIGN 11).
- SQLGlot 30.41 gaps the guard must handle: DML inside WITH and SELECT INTO parse as a
  `Select` root; `CHECKPOINT` parses as a bare `Column`; `SELECT 1\nDELETE FROM orders`
  parses as one query with an alias. Hence the guard's full-tree walk, INTO check,
  token pre-scan and regeneration, with read-only sessions as the backstop.

Known input fixes (owned by WP-7):

- **c06**: `semantic_cases.yaml` encodes a partial email mask (`p***@example.org`);
  the adopted policy is full redaction. Change the mask in `build_expected.py` to
  `'***'`, rebuild, and run `verify.py`. Rebuilding cross-source references needs the
  DuckDB `sqlite` extension (one download at rebuild time only; warded's own tests do
  not need it).
- Map the cases' neutral roles to demo principals: analyst -> `ana`, marketing -> `mo`,
  admin -> `ada`.

## 2. Dependency graph

```mermaid
flowchart LR
  F[Frozen contracts<br/>architect] --> WP1 & WP2 & WP3 & WP4 & WP5 & WP6 & WP7
  WP1[WP-1 Connectors + catalog]
  WP2[WP-2 SQL toolkit]
  WP3[WP-3 Semantic + search]
  WP4[WP-4 Policy]
  WP5[WP-5 Plan + execute]
  WP6[WP-6 Service + surfaces]
  WP7[WP-7 Evals + demo]
  WP2 -. qualify, lineage .-> WP4
  WP2 -. render, paginate, dialects .-> WP5
  WP2 -. truncate_time .-> WP3
  WP1 -. catalog, connectors .-> WP6
  WP3 & WP4 & WP5 -. components .-> WP6
  WP6 -. Warded .-> WP7
```

Dotted edges are *runtime* dependencies only: every package tests against fakes during
the parallel phase. To shorten the critical path, ship these first (day-1 deliverables):

| Package | Ship first | Unblocks |
|---|---|---|
| WP-2 | `qualify_columns`, `column_lineage`, `render`, `paginate`, `dialects.truncate_time`, `dialects.hash_text` | WP-4, WP-5, WP-3 |
| WP-1 | `NamespaceCatalog` (pure, no I/O) | WP-6 |
| WP-5 | `HmacCursorCodec`, `to_json_value` | WP-6 |
| WP-4 | `can`, `active_role`, `can_query_source` | WP-6 discovery tools |

## 3. WP-1: Connectors and catalog

**Goal.** Read-only, bounded, cancellable connections to every backend; the namespace
tree with fail-closed resolution.

| | |
|---|---|
| Owns | `src/warded/connectors/**`, `src/warded/catalog/**`, `tests/connectors/**`, `tests/catalog/**` |
| Implements | `Connector`, `Catalog`, `NamespaceChild` usage (`warded.interfaces`); `create_connector`, `build_physical`, `build_catalog`, `PhysicalCatalog` |
| Consumes | `config.models` (source configs, limits), `ir` (`IntrospectionScope`, `SourceSnapshot`, `FetchResult`), `types`, `errors` |
| Must not touch | everything outside its folders; never import SQLGlot in `connectors/` |

Acceptance (pending tests to turn green):

- `tests/connectors/test_embedded_connectors.py`: introspection of both demo databases
  (DuckDB native catalog `marketing`, default schema `main`); the backend itself refuses
  DELETE, ATTACH, PRAGMA, `SET lock_configuration`, `read_csv` (SOURCE_ERROR) even with
  the guard bypassed; `max_rows` with `overflow`; timeouts cancel (TIMEOUT) within the
  budget.
- `tests/connectors/test_network_sources.py` (`-m postgres`, CI service): read-only
  session and statement timeout on Postgres.
- `tests/catalog/test_catalog.py`: tree walk, short/full/case-insensitive resolution,
  hidden names never in candidates, native names (`marketing.main.campaigns`,
  `"main"."Campaigns"`, `CUSTOMERS`), system tables and homoglyphs unknown.

Also: source names must not equal any schema name (CONFIG_INVALID at build); sources
that fail introspection are kept with status `unavailable`; `column_tags` and
`relation_security` patterns from policies are applied to relations; MySQL is optional
in CI (add `-m mysql` tests if time allows).

## 4. WP-2: SQL toolkit

**Goal.** The read-only gate, name binding, column qualification, dialect rendering and
lineage, all on SQLGlot.

| | |
|---|---|
| Owns | `src/warded/sql/**`, `tests/sql/**` |
| Implements | `guard_sql`, `bind_sql`, `qualify_columns`, `columns_by_scan`, `render`, `paginate`, `dialects.{profile, truncate_time, hash_text}`, `functions.check_function`, `column_lineage` |
| Consumes | `Catalog`, `Visibility`, `SourceGate` (interfaces), `ir` (`BoundQuery`, `ScanRef`, `make_scan_ref`), `errors` |
| Must not touch | policy decisions (no grants, masks or rules here), connectors, catalog internals |

Acceptance:

- `tests/sql/test_guard.py`: every BLOCKED case lands on its code; every ALLOWED control
  passes (dollar quotes, trailing `;` and comments, quoted aliases containing `;`,
  FROM-first, `EXCLUDE`, `replace()`, SQLite `date()` modifiers, recursive CTE); parse
  errors carry a position.
- `tests/sql/test_bind.py`: bound ASTs contain no backend names; CTE shadowing;
  native and cross-source name forms; CROSS_SOURCE_DENIED and UNKNOWN_RELATION cases.
- `tests/sql/test_render.py`: grains execute on SQLite and DuckDB to Monday-based
  period starts; SQLite hash uses `warded_sha256`; pagination keeps ORDER BY and adds a
  probe row; dialect capabilities.
- **Corpus gate**: once WP-7 has wired the corpus, every guard-level case in
  `evals/governance/attacks.yaml` (families WRITE_DENIED, MULTI_STATEMENT, PARSE_ERROR,
  FUNCTION_DENIED, LIMIT_EXCEEDED) must land in its family, and no `ok-*` case may be
  blocked by the guard. Tune `functions.py` allow-lists against it.

## 5. WP-3: Semantic layer and glossary search

**Goal.** Validate Ossie-shaped models, compile semantic queries to bound canonical SQL,
round-trip Ossie, rank names with BM25.

| | |
|---|---|
| Owns | `src/warded/semantic/**`, `src/warded/search/**`, `tests/semantic/**` |
| Implements | `SemanticRegistry` (via `build_registry`), `SemanticCompiler` (`SemanticCompilerImpl`), `export_ossie`, `import_ossie`, `SearchIndex` (`BM25Index`, `build_index`) |
| Consumes | `config.models` (model files), `ir` views and `BoundQuery`, `sql.dialects.truncate_time` (WP-2; shim until it lands), `Catalog` |
| Must not touch | policy (the compiler never checks grants), planner, demo model files (request changes) |

Acceptance:

- `tests/semantic/test_semantic.py`: registry exposes datasets and metrics under
  `semantic.default.<model>`; hidden fields excluded from dimensions; single-leg compile
  with output names `orders.order_date__month`, `revenue`, `order_count`; ROAS compiles
  to two legs over both sources; UNKNOWN_METRIC, UNKNOWN_DIMENSION, INVALID_GRAIN
  errors; lossless Ossie round trip with `nonportable_extensions[vendor_name=warded]`;
  BM25 ranks `aov` first for "average order value" and returns nothing invisible.
- At integration: all 20 semantic cases pass through `Warded` (WP-7 runner).

## 6. WP-4: Policy engine

**Goal.** Grants, masks, row rules and `govern`, the single enforcement point; explain
and audit views; the policy linter.

| | |
|---|---|
| Owns | `src/warded/policy/**`, `tests/policy/**` |
| Implements | `PolicyEngine` (`PolicyEngineImpl`, `build_policy_engine`), `grants.decide`, `grants.most_specific_grant`, `rules.compile_rule`, `rules.explain_rule`, `masks.mask_expression`, `explain.explain_grants`, `explain.audit_grants`, `lint.lint_policies` |
| Consumes | `config.models` (policies), `Catalog`, `SemanticRegistry` (fields for semantic grants), `ir` (`ScanPolicy`, `GovernedScan`, `GovernedQuery`, `seal_governed`), `sql.qualify_columns`, `sql.column_lineage`, `sql.dialects.hash_text` (WP-2) |
| Must not touch | binder, planner, connectors; never render final SQL for a backend |

Acceptance:

- `tests/policy/test_policy.py`: most specific grant wins and `[]` denies; missing
  attribute fails closed; `SELECT *` drops `unit_cost` and an explicit reference is
  COLUMN_DENIED; masks are applied at the scan (`'***'` inside the governed select) and
  the result verifies its seal; `via` propagates EMEA to `ad_spend_daily`; marketing
  cannot raw-query shop; `explain_grants` verdicts and privacy of `roles_that_allow`;
  explaining another subject needs `explain_any`; demo lint has no errors.
- At integration: corpus categories `mask-*`, `deny-*`, `rf-*` pass with
  `matches_policy_oracle`.

## 7. WP-5: Planning and execution

**Goal.** Turn a sealed governed query into fragments, run them (in parallel, bounded,
cancellable), federate across sources, cache, shape results and sign cursors.

| | |
|---|---|
| Owns | `src/warded/plan/**`, `src/warded/exec/**`, `src/warded/cursor.py`, `tests/plan/**`, `tests/exec/**` |
| Implements | `Planner` (`PlannerImpl`), `Executor` (`ExecutorImpl`), `FederationEngine`, `ResultCache` (`TtlCache`), `shape_result`, `to_json_value`, `CursorCodec` (`HmacCursorCodec`) |
| Consumes | `ir` (all planning/execution types, `verify_seal`, `inline_scans`), `sql.render`, `sql.paginate`, `sql.dialects.profile` (WP-2), `Connector` (WP-1 at runtime), `CursorCodec` |
| Must not touch | governance (never add, drop or alter a governed scan's projection or WHERE), connectors' internals |

Acceptance:

- `tests/plan/test_planner.py`: single-source push-down with a probe row and no scan
  names left; cross-source split with single-scan conjuncts pushed into the fragment
  and `row_cap` set; federation disabled -> CROSS_SOURCE_DENIED; tampered governed
  query -> INTERNAL_ERROR.
- `tests/exec/test_exec.py`: cursor round trip and binding to subject, role, config
  version; tamper detection; JSON value shaping; federation engine joins loaded
  fragments and refuses file access; cache expiry.
- At integration: corpus `res-*` (timeouts, caps) and `xs-*` (federated cases) pass.

## 8. WP-6: Service and surfaces

**Goal.** The `Warded` core that runs the pipeline frame for every tool, identity
resolution, audit sinks, and the MCP, REST and CLI surfaces.

| | |
|---|---|
| Owns | `src/warded/service.py`, `src/warded/identity/**`, `src/warded/audit/sinks.py`, `src/warded/surfaces/**`, `Dockerfile`, `.dockerignore`, `tests/service/**`, `tests/surfaces/**` |
| Implements | `Warded` (all tool methods, `call`, `from_project`, `close`), `IdentityResolver` (`build_resolver`), `AuditSink`s (`JsonlSink`, `StdoutSink`, `build_sink`), `redact_literals`, `sql_fingerprint`, `build_mcp_server`, `run_stdio`, `run_http`, `create_app`, the Typer commands |
| Consumes | every interface; the factories of WP-1..WP-5 |
| Must not touch | component internals; surfaces may import only the service and frozen contracts (contract test) |

Acceptance:

- `tests/service/test_service_e2e.py` (demo data): roles and ROLE_NOT_ASSIGNED;
  role-filtered listing; describe shows masked and denied columns; masked SQL with
  annotations; case c01 numbers; marketing raw shop SQL -> CROSS_SOURCE_DENIED;
  pagination stops at `max_rows` with `truncated` and no cursor; explain shows
  federated fragments and row rules; denied calls are audited with names recorded.
- `tests/surfaces/test_surfaces.py`: MCP tools in contract order with read-only
  annotations; REST 401 without a token and `/healthz` open; CLI help (already green).
- Manual check: `warded serve mcp` over stdio answers `tools/list` for a local client;
  no Docker build is required (the Dockerfile is reviewed, not built, in v1 CI).

## 9. WP-7: Evals and demo

**Goal.** Executable proof: the semantic suite, the attack-corpus runner with its
policy oracle, the optional BIRD runner wired to warded, and the demo walkthrough.

| | |
|---|---|
| Owns | `src/warded/evals/**`, `evals/**`, `demo/generate.py`, `demo/verify.py`, `demo/build_expected.py`, `demo/expected/**`, `demo/README.md`, `tests/evals/**`, `.github/workflows/evals.yml` |
| Implements | `run_semantic_cases`, `run_attack_corpus`, `EvalReport.to_markdown`; BIRD integration (`evals/bird/`) |
| Consumes | `Warded` (WP-6) at runtime; until then, write and unit-test the runner logic (case loading, family comparison, invariants, oracle fixture building) against a fake `Warded` |
| Must not touch | product code outside `src/warded/evals/`; demo config files (request changes) |

Acceptance:

- `tests/evals/test_evals.py` (`-m eval`): all semantic cases pass; the attack corpus
  reports zero leaks and zero over-blocks (SAFE_DEVIATION allowed and listed).
- The runner implements every invariant in `evals/governance/README.md`, including
  `db_unchanged` checksums, `no_file_created`, a local canary listener for
  `no_canary_hit`, `completes_within_s`, and the per-role oracle (mask in place, delete
  filtered rows and children, drop denied columns, run unchanged, compare as multisets
  or ordered lists, prefix when capped, error-for-error).
- BIRD: `evals/bird/bird_runner.py` unchanged in spirit (stdlib, download at run time,
  never vendored, CC BY-SA attribution); add a `warded` executor mode that runs
  predictions through `query_sql` (admin role) and reports *guard compatibility* (gold
  SQL accepted and equal to direct execution) next to EX. `evals.yml` runs it only on
  `workflow_dispatch`.
- `demo/README.md`: build the data, then a walkthrough per persona (ana, mo, ada, gus)
  covering discovery, a semantic query, masked SQL, a refused cross-source query with
  its `explain_grants`, explain of ROAS, and MCP client configuration.

## 10. Contract change requests

Write a short note in your handoff (or ask the coordinator) with: the file and symbol,
the proposed change, why the current contract blocks you, and who else is affected.
The coordinator approves, the architect (or integrator) edits the frozen file once,
regenerates `docs/schemas/` (`uv run python scripts/gen_schemas.py`) and tells every
affected package. Never edit a frozen file yourself.

## 11. Handoff note (each package)

- Built: modules and public functions now implemented.
- Tests: pending markers removed; new tests added; exact `pytest` summary line.
- Deferred: anything left as `NotImplementedError`, with the reason.
- Contract change requests: none, or the list.
- Risks found: for example a SQLGlot behaviour another package should know.

## 12. Integration step

Run by one integrator after all packages hand off:

1. **Assets**: confirm section 1 files are in place and `uv run demo/generate.py` and
   `uv run demo/verify.py` pass (regenerated c06).
2. **Merge** each package (no overlapping files by construction). Resolve contract
   change requests first, regenerate schemas, rerun contract tests.
3. **Wire** `Warded.from_project`: connectors -> `build_physical` -> `build_registry` ->
   `build_catalog` -> `build_policy_engine` (fails on lint errors) -> compiler ->
   planner -> executor (+ cache) -> cursor codec -> identity resolver -> audit sink ->
   search index.
4. **Green gates**, in order: `ruff check`, `ruff format --check`, `mypy`, `pytest -q`
   (no `pending` markers left: `grep -rn "pending(" tests` is empty), Postgres job,
   `pytest -m eval` (semantic 20/20; corpus 0 leaks, 0 over-blocks).
5. **Persona smoke test** through each surface: CLI `--as`, MCP stdio from a local
   client, REST with the demo tokens.
6. **Docs**: README quick start verified line by line; DESIGN updated for any approved
   contract change; demo walkthrough output pasted from a real run.
7. **Release prep (not in v1 scope unless asked)**: Docker build, PyPI trusted
   publishing workflow.

## 13. Definition of done for v1

- All seven packages merged; no `NotImplementedError` reachable from a tool.
- CI green: lint, format, mypy strict, unit + e2e, Postgres service job.
- Evals: semantic 20/20; attack corpus 0 leaks, 0 over-blocks; BIRD runner self-test
  (`ORACLE=1`) at 100% EX when run manually.
- README walkthrough reproducible from a clean clone in under five minutes.
