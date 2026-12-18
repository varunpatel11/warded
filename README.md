# warded

**A governed semantic layer for AI agents.** Point it at your own databases with a few
YAML files. Agents discover data step by step, query curated metrics or guarded SQL,
and ask why they can or cannot see something. Every call is checked against role
grants, column masks and row rules at one enforcement point, and every call is audited.

> Status: pre-alpha. The design is frozen and the skeleton is in place; components are
> being built in parallel against the contracts in `src/warded/`. See
> [docs/DESIGN.md](docs/DESIGN.md) and [docs/BUILD-PLAN.md](docs/BUILD-PLAN.md).

## Why

Open-source semantic layers give agents metrics but keep per-person row and column
security in a paid tier, or leave it out. Database MCP servers run SQL behind a
"read-only" wrapper that stacked statements have already bypassed. warded puts the
missing piece, governance, in the core:

- **One namespace** `source.catalog.schema.relation` over tables, views, curated models
  and metrics, walked with one list tool and one describe tool.
- **Semantic layer** in YAML shaped like [Apache Ossie](https://github.com/apache/ossie),
  compiled per dialect with [SQLGlot](https://github.com/tobymao/sqlglot);
  `explain_query` shows the generated SQL and column lineage.
- **Three query modes**: metrics by dimensions and time grain; guarded SQL on one
  source; simple cross-source joins in an embedded DuckDB.
- **Governance**: identity per call, one active role, deny-by-default grants, masks and
  row rules applied at the scan on every path, one sealed enforcement point before any
  cross-source split, layered read-only defences, limits, a JSONL audit log, and
  `explain_grants` that answers in your own terms.
- **Agent-friendly answers**: stable error codes with hints and candidates; results
  that say when they are truncated, filtered, masked, cached or federated; signed,
  stateless pagination cursors.
- **Surfaces**: MCP (official Python SDK v2, stateless), REST (FastAPI), CLI (Typer).

Sources: SQLite, DuckDB, Postgres and MySQL first-class; Snowflake, BigQuery and
Databricks as extras (`pip install 'warded[snowflake]'`).

## Quick start (target experience, being built)

```bash
git clone https://github.com/varunpatel11/warded && cd warded
uv sync
uv run demo/generate.py                      # builds demo/data/shop.sqlite + marketing.duckdb
uv run warded -c demo/warded.yaml --as ana ls semantic.default.commerce
uv run warded -c demo/warded.yaml --as ana semantic -m revenue -d orders.order_date --grain month
uv run warded -c demo/warded.yaml --as mo sql "SELECT count(*) FROM shop.orders"   # CROSS_SOURCE_DENIED
```

Use it from an MCP client (stdio, acting as a demo persona):

```json
{
  "mcpServers": {
    "warded-demo": {
      "command": "uv",
      "args": ["run", "warded", "-c", "demo/warded.yaml", "--as", "ana", "serve", "mcp"]
    }
  }
}
```

## Layout

```
src/warded/          package (frozen contracts at the top level; components in subpackages)
demo/                demo project: SQLite shop + DuckDB marketing, models, roles
evals/               governance attack corpus and the optional BIRD runner
docs/                DESIGN.md, BUILD-PLAN.md, generated JSON Schemas
tests/               contract tests (green) and pending acceptance tests per work package
```

## Development

```bash
uv sync                         # Python 3.12+, installs dev tools
uv run pytest -q                # contract tests pass; pending tests are xfail until built
uv run ruff check && uv run ruff format --check
uv run mypy                     # strict, on src/
uv run python scripts/gen_schemas.py   # after changing a frozen model
```

## Built with AI assistance

Varun Patel designed and directed this project. Claude (Anthropic) helped implement
it: drafting code, tests and documentation under his review.

## Licence

[Apache-2.0](LICENSE).
