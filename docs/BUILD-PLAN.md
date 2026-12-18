# warded: how it was built

warded was built as seven work packages (WP-1 to WP-7) against contracts written first,
then integrated and reviewed. This page maps the packages to the code, so the
`Owner: WP-n` lines in module docstrings and the package labels in
[DESIGN.md](DESIGN.md) point somewhere. Decisions taken while integrating and reviewing
are in [DECISIONS.md](DECISIONS.md).

## 1. Method

1. **Contracts first.** The shared types, error codes, tool models, pipeline IR and
   component protocols were written before any implementation:
   `src/warded/{types,errors,context,results,contracts,ir,interfaces,schemas}.py`,
   `src/warded/config/`, `src/warded/audit/events.py`, and the JSON Schemas generated
   from them in `docs/schemas/` (`uv run python scripts/gen_schemas.py`). Components
   depend on these protocols, never on each other's classes.
2. **One owner per file.** Each package owned its own source and test folders; no two
   packages edited the same file, and none edited a contract. A package that needed a
   contract change asked for it; each request and its outcome is in
   [DECISIONS.md](DECISIONS.md) section 2.
3. **Tests against fakes.** Packages were built in parallel, each tested against
   `tests/support/demo_catalog.py` (`FakeCatalog`, `demo_relations()`) and hand-built IR
   objects rather than against each other.
4. **Acceptance tests first.** Each package started from acceptance tests that were
   written with the contracts and marked pending until the package made them pass.
5. **Integration.** The packages were merged in dependency order, the service wired
   (section 4) and the gates of section 5 run; then five rounds of security review
   followed, each with its fixes ([DECISIONS.md](DECISIONS.md) sections 4 to 8).

## 2. Packages

```mermaid
flowchart LR
  C[Contracts] --> WP1 & WP2 & WP3 & WP4 & WP5 & WP6 & WP7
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

Dotted edges are runtime dependencies.

| Package | Goal | Code | Tests |
|---|---|---|---|
| WP-1 | Read-only, bounded, cancellable connections to every backend; the namespace tree with fail-closed resolution | `src/warded/connectors/`, `src/warded/catalog/` | `tests/connectors/`, `tests/catalog/` |
| WP-2 | The read-only gate, name binding, column qualification, value-size bounds, dialect rendering and lineage, all on SQLGlot | `src/warded/sql/` | `tests/sql/` |
| WP-3 | Validate Ossie-shaped models, compile semantic queries to bound canonical SQL, round-trip Ossie, rank names with BM25 | `src/warded/semantic/`, `src/warded/search/` | `tests/semantic/` |
| WP-4 | Grants, masks, row rules and `govern`, the single enforcement point; explain and audit views; the policy linter | `src/warded/policy/` | `tests/policy/` |
| WP-5 | Turn a sealed governed query into fragments, run them in parallel, federate across sources, cache, shape results and sign cursors | `src/warded/plan/`, `src/warded/exec/`, `src/warded/cursor.py` | `tests/plan/`, `tests/exec/` |
| WP-6 | The `Warded` service that runs the pipeline frame for every tool; identity, audit sinks; the MCP, REST and CLI surfaces | `src/warded/service.py`, `src/warded/identity/`, `src/warded/audit/sinks.py`, `src/warded/surfaces/` | `tests/service/`, `tests/surfaces/` |
| WP-7 | Executable proof: the semantic suite, the attack-corpus runner with its policy oracle, the optional BIRD runner, the demo | `src/warded/evals/`, `evals/`, `demo/` | `tests/evals/` |

## 3. What each package had to prove

- **WP-1**: introspection of both demo databases; the backend itself refuses DELETE,
  ATTACH, PRAGMA, `SET lock_configuration` and file readers even with the guard
  bypassed; `max_rows` with overflow; timeouts cancel within the budget; a read-only
  session and statement timeout on Postgres; hidden names never appear as candidates;
  system tables and homoglyphs are unknown.
- **WP-2**: every blocked guard case lands on its code and every allowed control passes;
  bound queries contain no backend names; grains execute on SQLite and DuckDB; every
  guard-level case of the attack corpus lands in its family and no allowed case is
  blocked by the guard.
- **WP-3**: datasets and metrics under `semantic.default.<model>`; hidden fields excluded
  from dimensions; ROAS compiles to two legs over both sources; lossless Ossie round
  trip; search returns nothing the caller cannot discover.
- **WP-4**: the most specific grant wins and `[]` denies; a missing attribute fails
  closed; `SELECT *` drops denied columns and an explicit reference is COLUMN_DENIED;
  masks apply inside the governed scan; `via` rules propagate to child tables; explain
  never confirms hidden objects; the demo policies lint clean.
- **WP-5**: single-source push-down with no scan names left; cross-source split with
  single-scan filters pushed into fragments; tampered governed queries refused; cursors
  bound to subject, role, tool and config version; the federation engine refuses file
  access.
- **WP-6**: role-filtered discovery; masked and denied columns in `describe_relation`;
  pagination stops at `max_rows`; every call audited, including refusals; REST answers
  401 without a token.
- **WP-7**: all semantic cases pass; the attack corpus reports zero leaks and zero
  over-blocks; the demo walkthrough runs per persona (ana, mo, ada, gus).

## 4. Wiring order

`build_components` in `src/warded/service.py` builds the components in dependency
order: connectors, physical catalog, semantic registry, catalog, policy engine (startup
fails on policy lint errors), semantic compiler, planner, executor and cache, cursor
codec, identity resolver, audit sink, search index.

## 5. Gates

Every change runs, in order: `uv run ruff check .`, `uv run ruff format --check .`,
`uv run mypy` (strict), `uv run pytest -q` (unit, end-to-end and the evals), the
Postgres job in CI, `uv run python -m warded.evals semantic` (every case passes) and
`uv run python -m warded.evals governance` (zero leaks, zero over-blocks). The optional
BIRD run is manual (`.github/workflows/evals.yml`, [evals/bird/](../evals/bird/)).
