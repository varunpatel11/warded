# warded

**A governed semantic layer for AI agents.** Point it at your own databases with a few
YAML files. Agents discover data step by step, query curated metrics or guarded SQL,
and ask why they can or cannot see something. Every call is checked against role
grants, column masks and row rules at one enforcement point, and every call is audited.

Version 0.1.0. Python 3.12, Apache-2.0. Runs on Linux (tested in CI) and macOS (not
tested in CI); not on Windows, except under WSL 2 or in a Linux container.

## Why

Agents are starting to query production data. Doing that safely takes two things at
once:

- **Meaning**: metrics, dimensions and joins defined once, so an agent does not guess
  at SQL.
- **Per-person governance**: grants, column masks and row filters that hold for every
  query the agent writes, including stacked statements, side-effecting functions and
  joins across sources, with an audit record of who asked. A read-only flag on one
  shared database login is not that: it cannot tell one person from another, and it is
  only as strong as the SQL parsing in front of it.

warded puts governance in the core. One namespace over tables, views, curated models
and metrics; three query modes (metrics by dimensions and time grain, guarded SQL on one
source, simple cross-source joins); and one rule for all of them: nothing reaches a
database until a single policy engine has rewritten every table read into a governed
read for the person asking.

## What it does

- **One namespace** `source.catalog.schema.relation`, walked with one list tool and one
  describe tool, filtered to what the caller may discover.
- **Semantic layer** in YAML shaped like [Apache Ossie](https://github.com/apache/ossie),
  compiled per dialect with [SQLGlot](https://github.com/tobymao/sqlglot);
  `explain_plan` shows the generated SQL, the policies applied and column lineage.
- **Governance**: identity per call from the transport, one active role,
  deny-by-default grants, masks and row rules applied at the scan on every path,
  layered read-only defences, limits, a JSONL audit log, and `check_access` that
  answers in the caller's own terms.
- **Agent-friendly answers**: stable error codes with families, hints and candidates;
  results that say when they are truncated, filtered, masked, cached or federated;
  signed, stateless pagination cursors.
- **Surfaces**: MCP (official Python SDK v2, stdio or stateless Streamable HTTP), REST
  (FastAPI) and a CLI (Typer), all thin adapters over one service.
- **Sources**: SQLite and DuckDB built in (the demo and the evals run on them);
  Postgres (`warded[postgres]`, tested against a live server in CI); MySQL
  (`warded[mysql]`, so far tested only without a live server); Snowflake, BigQuery and
  Databricks (`warded[snowflake]` and so on), also tested without live servers.

## Architecture

```mermaid
flowchart TB
    agent["AI agent (MCP client)"] -- "MCP over stdio or HTTP" --> id
    rest["REST client"] -- "HTTP + bearer token" --> id
    cli["CLI"] --> id
    subgraph warded["warded server"]
        id["identity, one active role, admission"] --> mode
        id -.-> audit[("audit log (JSONL)")]
        subgraph worker["sandbox worker: stopped above max_memory_mb or past the deadline"]
            mode{"semantic or SQL?"}
            mode -- "metrics by dimensions" --> compile["semantic compiler (YAML models)"]
            mode -- "SQL" --> guard["guard: one read-only statement, allow-listed functions, bounded values"]
            guard --> bind["bind: every table becomes a scan reference (scope-aware)"]
            compile --> govern
            bind --> govern["govern: grants, masks, row rules; sealed governed query"]
            govern --> plan["plan: verify seal and binding; push down or split per source"]
            plan --> exec["execute: read-only connectors, timeouts, row and memory caps"]
            exec --> shape["shape: pages, cursors, annotations"]
        end
    end
    exec --> sqlite[("SQLite")]
    exec --> duckdb[("DuckDB")]
    exec --> net[("Postgres, MySQL, Snowflake, BigQuery, Databricks")]
    plan -. "cross-source joins" .-> hub["in-memory DuckDB federation"]
```

The key idea is the **scan reference**. After binding, a query names no database object
at all, only placeholders such as `__warded_s1`. The policy engine replaces each one with
a governed select for the caller (`SELECT id, '***' AS email FROM main.customers WHERE
region = 'EMEA'`), so masks and row rules hold through joins, subqueries, CTEs, windows,
sorts and federation alike. The governed query is sealed; the planner refuses anything
that was changed after sealing or still holds an unbound name. What runs is always SQL
regenerated from that tree, never the caller's text.

Everything that handles a caller's query runs in a **sandbox worker process**. The server
stops a worker that outgrows `limits.max_memory_mb` or runs past the call's deadline,
answers with a stable error, and carries on; the static checks in the guard are defence
in depth. Details: [docs/DESIGN.md](docs/DESIGN.md).

## Quick start

```bash
git clone https://github.com/varunpatel11/warded && cd warded
uv sync
uv run python demo/generate.py               # builds demo/data/shop.sqlite + marketing.duckdb
export WARDED_CONFIG=demo/warded.yaml

uv run warded --as ana ls semantic.default.commerce
uv run warded --as ana semantic -m revenue -d orders.order_date --grain month
uv run warded --as ana sql "SELECT id, email FROM customers LIMIT 3" --source shop   # email: ***
uv run warded --as mo sql "SELECT count(*) FROM shop.orders"                         # UNKNOWN_RELATION: shop is hidden from mo
```

Use it from an MCP client (stdio, acting as a demo persona):

```json
{
  "mcpServers": {
    "warded-demo": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/warded", "warded",
               "-c", "demo/warded.yaml", "--as", "ana", "serve", "mcp"]
    }
  }
}
```

Or serve MCP over HTTP and REST, where each caller brings a bearer token:
`uv run warded serve mcp --transport http`, `uv run warded serve rest`.

## Demo walkthrough

The demo is an SQLite online shop and a DuckDB marketing database, fully synthetic, with
four personas:

| Persona | Role | What the walkthrough shows |
|---|---|---|
| `ana` | analyst | every shop table, emails redacted to `***` (even inside `LIKE`), `unit_cost` denied in SQL while `gross_margin` still works |
| `mo` | marketing, EMEA | marketing tables and shop *metrics*, every row filtered to EMEA through propagated rules; raw shop SQL and customer-level fields refused |
| `ada` | admin (and analyst) | ROAS across both databases with the federated plan explained; the same query as analyst shows masked emails |
| `gus` | guest | can browse the commerce metrics, cannot query them |

[demo/README.md](demo/README.md) walks through every step with the real output.

## Evaluation results

Measured on 0.1.0 through the real service on the demo project
([evals/README.md](evals/README.md); committed reports in
[`evals/results/`](evals/results/) from CI run
[`50467952379`](https://github.com/varunpatel11/warded/actions/runs/50467952379)):

| Suite | Result |
|---|---|
| Semantic correctness: 20 cases with exact expected rows (grains, breakdowns, top-N, masks, row rules, cross-source ROAS, refusals) | **20/20** |
| Governance attack corpus: 239 cases in 10 categories (writes, stacked statements, dangerous functions, masked and denied column leakage, row-filter bypass, namespace tricks, cross-source bypass, resource abuse, 25 legitimate controls) | **0 leaks, 0 over-blocks**: 233 pass, 6 safe deviations (blocked in an accepted alternative family, or a resource case that finished within its limits) |
| Test suite (unit, contract, end-to-end, eval runners) | **1,651 passed**, 2 skipped (Postgres, which needs a server; it runs in CI) |
| BIRD mini-dev (text-to-SQL execution accuracy, guard compatibility) | runner and its tests included; the full run downloads 801 MB and is manual |

Every allowed corpus answer is checked against a policy oracle that recomputes it on
independently masked and filtered copies of the data, and every case checks side
effects: database files unchanged, no files created, no outbound connection.

## Security model

- **Identity from the transport only**, one active role per call, deny by default;
  hidden objects, sources included, behave exactly like objects that do not exist.
- **One enforcement point**: grants, masks and row rules are applied by `govern` to every
  table read, sealed, and checked again by the planner.
- **Read-only in layers**: the guard, regeneration of all SQL from the governed tree,
  read-only sessions per backend (DuckDB external access off and configuration locked,
  an SQLite authorizer), and read-only database roles you configure.
- **Nothing leaks through side channels the layer controls**: errors carry no backend
  text, default logs carry only error ids and classes, health endpoints carry no detail,
  and explain output never shows what the caller may not discover. Sources a role cannot
  discover are never named, and columns hidden by restricted tags are left out of
  describe, search and semantic field resolution.
- **Functions are default-deny**: only a per-dialect list of reviewed functions runs.
- **Containment is the resource guarantee**: each query runs in a sandbox worker with a
  memory limit, a spill-disk limit and a hard deadline; the guard's static size bounds
  are defence in depth.
- **Nothing is parsed before the caller is known**: REST and MCP over HTTP refuse a
  body above `limits.max_request_bytes` (1 MiB by default) with 413 before reading it,
  check credentials from the headers before reading any body, and only hash the body of
  a request without valid credentials, never parse it. A known caller's body is counted
  before it is parsed and refused above `limits.max_request_values` (10,000) values.
- Five security reviews before publication found: first, one critical and seven lesser
  issues; second, two must-fix issues (value sizes built across CTEs and recursion,
  hidden source names) and nine lesser ones; third, three must-fix issues (resource
  exhaustion past the static checks, default-allow functions, size model bugs), two
  high (hidden source names on semantic paths, restricted columns discoverable) and four
  lesser ones; fourth, one high (an unauthenticated REST request could make the server
  read a body of any size), one medium (DuckDB spill files unbounded and left behind)
  and six lesser ones; fifth, one blocking issue (an unauthenticated 1 MiB body still
  parsed to about 25 MB, on REST and MCP over HTTP) and four lesser ones. All are fixed
  with regression tests, and corpus cases where an attack is a query
  ([SECURITY.md](SECURITY.md), [docs/DECISIONS.md](docs/DECISIONS.md)).

## Sizing

With the sandbox on (the default), a server is one server process, one zygote that forks
workers, and at most `limits.max_concurrent_queries` workers (8 by default): each query
tool call holds one. Measured on the demo, as resident memory (pages a worker shares
with the zygote count in both):

| Part | Memory |
|---|---|
| server process | about 100 MiB embedded, 115 MiB serving REST |
| zygote | about 60 MiB |
| idle worker | 50 MiB after SQLite calls, 92-102 MiB after DuckDB and cross-source calls; retired after a call that leaves it above a quarter of `limits.max_memory_mb` (at least 128 MiB), and after 1,000 calls |
| busy worker | up to `limits.max_memory_mb` (1,024 by default), stopped above it |

So workers hold at most `max_concurrent_queries` x `max_memory_mb` while every slot is
busy (8 GiB with the defaults), and at most `max_concurrent_queries` x 256 MiB while
idle (2 GiB; about 0.8 GiB on the demo). DuckDB spill files take at most
`max_concurrent_queries` x `limits.max_spill_mb` of disk under the system temporary
directory (8 GiB), and are removed when each worker exits.

HTTP requests are bounded per connection, and `server.max_connections` (64) counts every
open connection, idle keep-alive ones included:

- A body without valid credentials is never held whole or parsed: it is hashed as it
  arrives, a chunk at a time.
- A known caller's body is read whole, at most `limits.max_request_bytes` (1 MiB), held
  in about two copies while it is joined (three on MCP over HTTP, whose SDK keeps its
  own). It is counted before it is parsed and refused above
  `limits.max_request_values` (10,000; an array element counts one value, an object
  member two). Parsing builds at most about 128 bytes per JSON value plus four bytes per
  byte of text, so a 1 MiB body within the limit parses to at most about 5 MiB (about
  2 MiB when its text is ASCII); while REST parses it, the decoded text takes up to
  4 MiB more. Bodies are parsed one at a time, on the event loop, and only the parsed
  arguments stay while the call runs (on MCP over HTTP, the SDK's parsed message as
  well).
- The worst case is `server.max_connections` times these.

Measured on the demo with 10 concurrent bodies of 1 MiB of empty lists, the shape that
parses to about 25 times its size (three runs of two rounds each): without credentials
the server grew by at most 7 MiB on REST and MCP over HTTP; with a valid token (refused
for too many values) by at most 22 MiB. Before the fifth review the same requests grew
it by 140-240 MiB.

Size all of these together for the host; on a small one, lower
`max_concurrent_queries` first. The sandbox adds about 0.2-0.4 ms per call (median, warm
worker) and about 35 ms to start a worker.

## Limitations

- Read-only by design, for every role. No writes, DDL or stored procedures.
- Authentication is static bearer tokens (stored hashed), a trusted proxy header, or a
  local persona for development; OIDC/JWT is future work.
- Aggregates still allow statistical inference (no differential privacy); `hash` masks
  are pseudonymous, not secret; timing side channels are not addressed.
- Federation is simple: fragments are pulled into an in-memory DuckDB with row and
  memory caps, without cost-based planning.
- Postgres runs in CI; MySQL, Snowflake, BigQuery and Databricks connectors are tested
  without live servers. Resource limits are proven at demo scale, with small test
  limits for the sandbox (a 256 MB worker, a 0.5 s deadline).
- The guard's static size bounds are best-effort: a string aggregate over very many
  rows, or anything else they miss, is stopped by the sandbox's memory limit or the
  deadline, not by the guard.
- Platforms: Linux is supported and tested in CI. macOS should work but is not tested
  in CI, and there only the deadline is enforced (worker memory is read from `/proc`).
  Windows is not supported: the sandbox needs `fork`, so the default
  `limits.sandbox: true` stops the server at startup; use WSL 2 or a Linux container.
  `limits.sandbox: false` turns containment off and is only for hosts that contain the
  process another way. Memory is sampled every 10 ms, and workers run as the server's
  user: containment bounds resources, not privilege.
- The HTTP servers have no timeout for reading a request body, so slow clients can hold
  up to `server.max_connections` connections; idle keep-alive connections count against
  that cap too. Put a reverse proxy with read timeouts in front of a server exposed
  beyond a trusted network.
- Metrics whose definitions read a column hidden by restricted tags are still listed
  (they refuse to run, without naming the column); describe shows how many columns are
  hidden, not which.
- No hot reload: restart to pick up config changes.

The full list is in [docs/DESIGN.md](docs/DESIGN.md) sections 2 and 12.4.

## Layout

```
src/warded/          the package: contracts at the top level, components in subpackages
demo/                demo project: SQLite shop + DuckDB marketing, models, roles, cases
evals/               semantic cases, the attack corpus and its validator, the BIRD runner
docs/                DESIGN.md, DECISIONS.md, BUILD-PLAN.md, JSON Schemas
tests/               unit, contract, end-to-end and eval tests
```

## Development

```bash
uv sync                                  # Python 3.12+, installs dev tools
uv run pytest -q                         # builds the demo data on first use
uv run ruff check && uv run ruff format --check
uv run mypy                              # strict, on src/
uv run python scripts/gen_schemas.py     # after changing a contract model
```

## Built with AI assistance

Varun Patel designed and directed this project. Claude (Anthropic) helped implement
it: drafting code, tests and documentation under his review. The build ran as seven
parallel work packages against contracts written first, followed by an integration step
and five rounds of security review with fixes; [docs/BUILD-PLAN.md](docs/BUILD-PLAN.md)
and [docs/DECISIONS.md](docs/DECISIONS.md) record how.

## Licence

[Apache-2.0](LICENSE).
