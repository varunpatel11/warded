# warded: design

A governed semantic layer for AI agents. Point it at your own databases with YAML.
Agents discover data progressively, query curated metrics or guarded SQL, and ask why
they can or cannot see something. Every call is checked against role grants, column
masks and row rules at one enforcement point, and every call is audited.

| | |
|---|---|
| Status | v1 design (18 Dec 2026); later decisions in [DECISIONS.md](DECISIONS.md) |
| Owner | Varun Patel |
| Language | Python 3.12 |
| Licence | Apache-2.0 |
| Build plan | [BUILD-PLAN.md](BUILD-PLAN.md) |
| Frozen code contracts | `src/warded/{types,errors,context,results,contracts,ir,interfaces}.py`, `src/warded/config/models.py`, `src/warded/audit/events.py` |
| Generated schemas | [docs/schemas/](schemas/) (tool inputs/outputs, config files) |

Contents: 1 Summary · 2 Goals · 3 Architecture · 4 Pipeline · 5 Namespace · 6 Configuration ·
7 Governance · 8 Semantic layer · 9 Planning and execution · 10 Agent surface ·
11 Errors · 12 Security · 13 Module map · 14 Tests and evals · 15 Future work ·
16 Decisions · 17 References

---

## 1. Summary

Agents that query production data need curated meaning (metrics, dimensions, joins)
and per-person governance (grants, column masks, row filters, audit) that holds for any
query they write. A read-only flag on one shared database login provides neither: it
cannot tell one person from another, and it is only as strong as the SQL parsing in
front of it (section 17 links a published stacked-statement bypass of such a server).
warded combines both in one small Python package:

- **One namespace** (`source.catalog.schema.relation`) over physical tables and curated
  models and metrics, walked with one list call and one describe call.
- **A semantic layer** in YAML shaped like Apache Ossie, compiled per dialect with
  SQLGlot, with `explain_query` returning the generated SQL and column lineage.
- **Three query modes**: semantic (metrics, dimensions, filters, grain), guarded SQL
  pinned to one source, and simple cross-source SQL joined in an embedded DuckDB.
- **Governance as the core**: identity per call, deny-by-default grants, scan-level
  masks and row rules, one sealed enforcement point before any split across sources,
  layered read-only defences, limits, a JSONL audit log, and person-centred
  `explain_grants`.
- **Agent ergonomics**: stable error codes with families, hints and candidates; result
  annotations (truncated, filtered, masked, cached, federated); stateless signed cursors.
- **Surfaces**: MCP (official Python SDK v2, protocol 2026-07-28, stateless), FastAPI
  REST and a Typer CLI, all thin adapters over the same core.

---

## 2. Goals and non-goals

### Goals (v1)

| # | Goal | Measured by |
|---|---|---|
| G1 | Config-only setup for SQLite, DuckDB, Postgres, MySQL; Snowflake, BigQuery, Databricks as extras | `warded check` passes on the demo; Postgres CI job |
| G2 | Four-part namespace with progressive, permission-filtered discovery | WP-1 and WP-6 acceptance tests |
| G3 | YAML semantic models (datasets, fields, relationships, measures, metrics, time grains) compiled per dialect, with explain and lineage | 20 verified semantic cases (`demo/expected/semantic_cases.yaml`) |
| G4 | Semantic, pinned-SQL and cross-source query modes through one pipeline | e2e tests; cross-source ROAS cases |
| G5 | Governance that holds under attack | 239-case attack corpus: zero leaks, zero over-blocks |
| G6 | Errors and results agents can act on without guessing | contract tests; error catalog section 11 |
| G7 | MCP, REST and CLI with identical behaviour | surface tests over one `Warded.call` |
| G8 | Quality gates | ruff, mypy strict, pytest, CI |

### Non-goals (v1)

- Any write, DDL or stored procedure. The layer is read-only, for every role.
- Authentication protocols (OIDC/JWT). v1 verifies static bearer tokens, a trusted
  proxy header or a local identity; JWT is future work behind the same interface.
- A SQL wire protocol for BI tools; vector search over documents.
- Cost-based federation, aggregate pushdown below joins, fragment fusion.
- Semantic SQL (querying models as tables), window and cumulative metrics, HAVING on
  metric values.
- Hot reload, multi-team publishing, an entitlement service with approvals.
- Natural-language-to-SQL. Agents write the query; warded governs it.
- Protection against statistical inference from aggregates (no differential privacy).

---

## 3. Architecture

```mermaid
flowchart LR
  subgraph Clients
    A1[AI agent<br/>MCP client]
    A2[App / script<br/>HTTP]
    A3[Operator<br/>CLI]
  end
  subgraph Surfaces["Thin surfaces (WP-6)"]
    M[MCP server<br/>SDK v2, stateless]
    R[FastAPI REST]
    C[Typer CLI]
  end
  subgraph Core["Warded core: one pipeline for every call"]
    ID[Identity resolver]
    G[SQL guard<br/>WP-2]
    B[Binder<br/>WP-2]
    SC[Semantic compiler<br/>WP-3]
    P[[Policy engine: govern<br/>single enforcement point<br/>WP-4]]
    PL[Planner<br/>WP-5]
    X[Executor + DuckDB federation<br/>WP-5]
    SH[Result shaper + cursors<br/>WP-5]
    AU[(Audit JSONL)]
    CAT[(Catalog<br/>WP-1)]
    REG[(Semantic registry<br/>WP-3)]
  end
  subgraph Sources["Your databases (read-only)"]
    S1[(SQLite)]
    S2[(DuckDB)]
    S3[(Postgres / MySQL)]
    S4[(Snowflake / BigQuery / Databricks)]
  end
  A1 --> M
  A2 --> R
  A3 --> C
  M & R & C --> ID
  ID --> G --> B --> P
  ID --> SC --> P
  P --> PL --> X --> SH
  B -.names.-> CAT
  SC -.models.-> REG
  P -.grants, masks, rules.-> CAT
  X --> S1 & S2 & S3 & S4
  SH --> AU
  ID --> AU
```

Design principles taken from the concept brief and prior art:

1. **One pipeline for every request.** Several code paths for one request broke
   security parity in a mature system; here MCP, REST and CLI call `Warded.call`.
2. **Governance is one explicit, sealed step** that later stages cannot skip or alter.
3. **Fail closed on names.** Unknown or ambiguous names stop the query; nothing passes
   through to a backend unresolved.
4. **Connectors never parse SQL.** They run the statement they receive, regenerated
   from the governed AST.
5. **Answers say how they were produced** (truncated, filtered, masked, cached,
   federated), so a short or empty answer is never mistaken for a business fact.
6. **Small and boring.** No forks of the parser or semantic engine; SQLGlot, SQLAlchemy,
   DuckDB, Pydantic and the official MCP SDK do the heavy lifting.

---

## 4. Request pipeline

Every call runs the same frame (implemented once in `warded.service.Warded`):

| # | Stage | Component (owner) | Input -> output | Refusal codes |
|---|---|---|---|---|
| 0 | Validate arguments | `Warded.call` (WP-6) | JSON -> contract model | INVALID_REQUEST, TOOL_RETIRED |
| 1 | Authenticate | `IdentityResolver` (WP-6) | `Credentials` -> `Principal` | UNAUTHENTICATED |
| 2 | Select role | `PolicyEngine.active_role` (WP-4) | principal + `role` arg -> one active role | ROLE_NOT_ASSIGNED |
| 3 | Admit | service semaphores (WP-6) | `CallContext` | BUSY |
| 4 | Decode cursor | `CursorCodec` (WP-5) | token -> original request + offset | INVALID_CURSOR, CURSOR_EXPIRED |
| 5a | Guard (SQL) | `guard_sql` (WP-2) | text -> one query AST | PARSE_ERROR, MULTI_STATEMENT, WRITE_DENIED, FUNCTION_DENIED, LIMIT_EXCEEDED, UNSUPPORTED_SQL |
| 6a | Bind (SQL) | `bind_sql` (WP-2) | AST -> `BoundQuery` | UNKNOWN_*, AMBIGUOUS_NAME, CROSS_SOURCE_DENIED |
| 5b-6b | Compile (semantic) | `SemanticCompiler` (WP-3) | `SemanticQuerySpec` -> `BoundQuery` | UNKNOWN_METRIC, UNKNOWN_DIMENSION, INVALID_GRAIN, NO_JOIN_PATH, AMBIGUOUS_JOIN_PATH, FANOUT_RISK |
| 7 | **Govern** (authorize + rewrite) | `PolicyEngine.govern` (WP-4) | `BoundQuery` -> sealed `GovernedQuery` | RELATION_DENIED, COLUMN_DENIED, UNKNOWN_COLUMN, ROW_POLICY_MISSING, ATTRIBUTE_MISSING |
| 8 | Plan | `Planner` (WP-5) | `GovernedQuery` -> `Plan` (fragments + remainder) | CROSS_SOURCE_DENIED, INTERNAL_ERROR (seal) |
| 9 | Render | `render` (WP-2) | AST -> SQL per dialect | UNSUPPORTED_SQL |
| 10 | Execute | `Executor` + connectors (WP-5, WP-1) | `Plan` -> `RawResult` | TIMEOUT, FRAGMENT_TOO_LARGE, RESULT_TOO_LARGE, SOURCE_UNAVAILABLE, SOURCE_ERROR |
| 11 | Shape | `shape_result` (WP-5) | `RawResult` -> `QueryResult` | (none) |
| 12 | Audit | `AuditSink` (WP-6) | `AuditEvent`, always, success or failure | INTERNAL_ERROR if `audit.required` and the write fails |

The intermediate representation is frozen in `src/warded/ir.py`:

```
guard -> bind -> govern (authorize + rewrite) -> plan -> render -> execute -> shape -> audit
         BoundQuery  GovernedQuery                Plan             RawResult  QueryResult
```

### 4.1 Two structural guarantees

**Bound ASTs never contain backend table names.** The binder and the semantic compiler
replace every physical table reference with a *scan reference*: a table named
`__warded_<scan_id>` (for example `__warded_s1 AS "o"`) that exists in no database.
Only the policy engine builds the governed select for each scan:

```sql
-- caller (analyst, pinned to shop):
SELECT id FROM customers WHERE email LIKE 'a%'
-- bound AST:
SELECT "c"."id" FROM __warded_s1 AS "c" WHERE "c"."email" LIKE 'a%'
-- governed scan s1 (analyst: email redacted; allow_all row rule):
SELECT id, name, '***' AS email, country, region, segment, signup_date FROM main.customers
-- rendered for SQLite (planner inlines the governed scan):
SELECT "c"."id" FROM (SELECT ... '***' AS email ... FROM main.customers) AS "c"
WHERE "c"."email" LIKE 'a%'
```

If any later stage forgot to inline a governed scan, the backend would fail on an
unknown table instead of reading ungoverned data.

**Governed queries are sealed.** `govern` signs the governed AST and every governed scan
with a per-process HMAC key (`warded.ir.seal_governed`). The planner calls `verify_seal`
before it splits anything; a mutation in between fails closed with INTERNAL_ERROR. Only
`warded.policy` may call `seal_governed` (a contract test enforces it). Optimisation
happens after the seal, on fragments whose governed scans are copied verbatim.

### 4.2 Why governance happens before the split

Policy is applied per scan, on the logical query, before the planner decides where each
part runs. A cross-source fragment is a governed scan (plus pushed-down predicates that
read the governed output), so the same masks and row rules hold whether a relation is
read alone, joined on one backend or pulled into the federation engine. The concept
brief records a real failure where cross-backend fragments skipped column checks; this
ordering makes that class of bug structural rather than a matter of discipline.

---

## 5. Namespace and naming

### 5.1 Addresses

Every object has a four-part address `source.catalog.schema.relation`:

| Backend | catalog | schema | relation | Example |
|---|---|---|---|---|
| SQLite | `default` | `main` | table/view | `shop.default.main.orders` |
| DuckDB | `default` (native catalog kept for native names) | schema | table/view | `marketing.default.main.campaigns` |
| Postgres | `default` (one database per source) | schema | table/view | `pg.default.public.orders` |
| MySQL | `default` | database | table/view | `my.default.sales.orders` |
| Snowflake | database | schema | table/view | `snow.ANALYTICS.PUBLIC.ORDERS` |
| BigQuery | project | dataset | table/view | `bq.my-proj.sales.orders` |
| Databricks | catalog | schema | table/view | `dbx.main.sales.orders` |
| Curated | domain | model | dataset or metric | `semantic.default.commerce.revenue` |

`semantic` is a reserved pseudo-source. A part that is not a plain identifier is
double-quoted (`shop.default.main."odd.name"`). Identifiers starting with `__warded` are
reserved for generated SQL.

### 5.2 Kinds

Every leaf is a relation tagged with a kind: `table`, `view`, `model` (a semantic
dataset over one physical relation) or `metric`. `list_namespace` and
`describe_relation` cover all kinds; `kind` is a filter. Backend views are hidden unless
`expose.views` is set; they are opaque, so policies attach to the view itself.

### 5.3 Resolution rules

| Where a name appears | Accepted forms | Rules |
|---|---|---|
| Tool arguments (`describe_relation`, `explain_grants`) | full address, or 1-3 trailing parts | exact match, else case-insensitive; exactly one *visible* match or UNKNOWN_RELATION / AMBIGUOUS_NAME with visible candidates |
| Pinned SQL (`query_sql` with `source`, native dialect) | `t`, `schema.t`, `native_catalog.schema.t` | dialect identifier normalisation (SQLGlot); a first part naming another source the role can discover raises CROSS_SOURCE_DENIED, one naming a source it cannot discover is an unknown name (UNKNOWN_RELATION); if the role cannot query the pinned source at all, the call fails with RELATION_DENIED before the SQL is parsed, even when it names no table |
| Cross-source SQL (`query_sql` without `source`, DuckDB dialect) | `source.t`, `source.schema.t`, `source.catalog.schema.t`, or `t` / `schema.t` unique across visible relations | each referenced source must pass the role's source gate, else CROSS_SOURCE_DENIED; a source the role cannot discover is not a source name at all (UNKNOWN_RELATION, exactly as for one that does not exist); SQL that names no table needs the gate on at least one source |
| Semantic queries | metric names (`model.metric` to qualify); dimensions as `dataset.field` | all metrics from one model; dimensions resolve inside that model |

Always: never apply Unicode normalisation (a homoglyph is a different, unknown name);
system catalogs (`sqlite_master`, `information_schema`, `pg_catalog`, `duckdb_*`) are
never catalogued, so they are unknown; a quoted string used as a table (a DuckDB
replacement scan such as `FROM '/etc/passwd'`) is unknown; CTE and derived-table names
shadow catalog names exactly as SQL scoping does. Source names must not equal any schema
name, so cross-source names cannot be ambiguous (checked at catalog build).

The binder normalises each written identifier once, per dialect (unquoted parts fold the
way the backend folds them, quoted parts stay exact), and the catalog compares those
parts exactly before trying a case-insensitive match; it never folds them a second time.
A column name that two visible sources of one scope both carry is AMBIGUOUS_COLUMN
(family COLUMN_DENIED) with the qualified candidates.

**CTE scoping.** Backends disagree about recursive CTEs, so the binder follows the
strictest rule (DuckDB's): inside `WITH RECURSIVE`, a CTE's own name refers to the CTE
only in the recursive term of its body (the right operand of the top-level UNION); in a
body that is not a UNION, or in the anchor of one, the name is the base table, bound
and governed like any other scan. A CTE sees only the CTEs defined before it. The binder
then renames every CTE and every reference it resolved to one to a reserved name
(`__wardedcte_<n>`, the written name stays as the alias). Callers cannot write
`__warded` identifiers (PARSE_ERROR), so if a backend ever scopes a name differently it
fails on an unknown table instead of reading one. `govern` and the planner both check
independently that every table is a scan reference or a CTE in its own scope
(`warded.sql.scoping`); anything else is INTERNAL_ERROR and nothing runs.

---

## 6. Configuration

A project is a directory with four kinds of file. JSON Schemas for each are generated
in [docs/schemas/config/](schemas/config/) (usable for editor validation). Secrets never
appear in these files: `*_env` fields name environment variables, and static tokens are
stored as SHA-256 hashes.

### 6.1 `warded.yaml` (project)

```yaml
version: 1
name: demo
sources: sources.yaml            # paths are relative to this file
models: ["models/*.yaml"]
policies: policies.yaml
identity:
  allow_local: false             # true lets CLI --as / MCP stdio --as act as a subject (dev only)
  tokens:                        # bearer token -> subject
    - {subject: ana, token_sha256: 09bac7f3...}   # sha256 hex of the token
    - {subject: svc-bot, token_env: WARDED_TOKEN_BOT}
  trusted_header: null           # or {enabled: true, subject_header: X-Forwarded-User, shared_secret_env: PROXY_SECRET}
limits:
  default_page_size: 100
  max_page_size: 1000
  max_rows: 10000                # hard cap across pages; never silent
  max_page_bytes: 1000000
  statement_timeout_s: 30
  request_timeout_s: 60
  max_concurrent_queries: 8
  max_concurrent_per_principal: 4
  fragment_max_rows: 100000      # cross-source pull cap per fragment
  max_value_bytes: 1000000
  cache_ttl_s: 0                 # 0 = fragment cache off
  max_sql_chars: 100000
  max_request_bytes: null        # HTTP body limit; null = max(1 MiB, 8 x max_sql_chars)
  max_request_values: 10000      # JSON values per HTTP body, counted before it is parsed
  sandbox: true                  # query tools in sandbox workers (needs fork)
  max_memory_mb: 1024            # per worker; stopped above it
  max_spill_mb: 1024             # DuckDB spill disk per worker; 0 = no spilling
federation: {enabled: true, memory_limit_mb: 512, threads: 2}
audit: {sink: jsonl, path: .warded/audit.jsonl, redact_literals: true, include_sql: true, required: true}
server: {host: 127.0.0.1, port: 8790, mcp_path: /mcp, rest_prefix: /v1, max_connections: 64}
search: {enabled: true}
cursor: {secret_env: WARDED_CURSOR_KEY, ttl_s: 3600}
```

### 6.2 `sources.yaml`

```yaml
version: 1
sources:
  - name: shop
    type: sqlite
    path: data/shop.sqlite
    description: Online shop orders.
  - name: marketing
    type: duckdb
    path: data/marketing.duckdb
    memory_limit_mb: 1024
  - name: warehouse
    type: postgres
    url_env: WAREHOUSE_URL        # or host/port/database/user + password_env
    statement_timeout_s: 20
    expose:
      schemas: [public, sales]    # default: every non-system schema
      include: ["*"]              # globs on schema.name
      exclude: ["*.tmp_*", "public._*"]
      views: false                # expose backend views (opaque)
      max_relations: 5000
    row_security: optional        # default stance for this source's relations
    federation: true              # may join with other sources
  - name: snow
    type: snowflake               # pip install 'warded[snowflake]'
    account: xy12345.eu-west-1
    user: WARDED_READER
    password_env: SNOW_PASSWORD
    warehouse: READ_WH
    database: ANALYTICS
    role: WARDED_READ_ONLY        # a role with SELECT only: the hard boundary
```

Other types: `mysql` (as postgres), `bigquery` (`project`, `location`,
`credentials_path_env`, `max_bytes_billed`), `databricks` (`server_hostname`,
`http_path`, `access_token_env`, `catalog`).

### 6.3 `models/*.yaml` (semantic models)

One file per model (one data product). The shape follows an Apache Ossie 0.3 document
(`name`, `description`, `ai_context`, `datasets` with `source`/`primary_key`/`fields`,
`relationships` with `from`/`to`/`from_columns`/`to_columns`/`cardinality`, `metrics`,
`nonportable_extensions`). Extensions are marked (ext):

```yaml
version: 1
name: commerce
domain: default                       # (ext) -> semantic.default.commerce.*
owner: sales-analytics@example.com    # (ext)
description: Orders, order lines, products and customers.
ai_context:
  instructions: Revenue counts only completed and shipped orders.
datasets:
  - name: orders
    source: shop.default.main.orders  # physical address (or Ossie {kind: table, identifier: [...]})
    primary_key: [id]
    default_time_dimension: order_date          # (ext)
    fields:
      - {name: id, datatype: Integer}
      - name: order_date
        datatype: Date
        dimension: {is_time: true, time_grains: [day, week, month, quarter, year]}  # time_grains (ext)
      - {name: status, datatype: String}
  - name: order_items
    source: shop.default.main.order_items
    primary_key: [order_id, product_id]
    fields:
      - {name: order_id, datatype: Integer}
      - {name: quantity, datatype: Integer}
      - {name: unit_price, datatype: Decimal}
      - {name: discount, datatype: Decimal}
      - name: net_price                         # calculated field
        expression: unit_price * (1 - discount)
    measures:                                   # (ext) named aggregates; exported as Ossie dataset metrics
      - name: line_revenue
        expression: SUM(quantity * unit_price * (1 - discount))
      - name: line_cost
        expression: SUM(quantity * products.unit_cost)   # field of a many-to-one dataset
      - name: distinct_orders
        expression: COUNT(DISTINCT order_id)             # inferred additive: false
  - name: products
    source: shop.default.main.products
    primary_key: [id]
    fields:
      - {name: category, datatype: String}
      - name: unit_cost
        datatype: Decimal
        extended_metadata: {hidden: true}       # Ossie: usable in measures, never a dimension
relationships:
  - {name: item_order, from: order_items, to: orders, from_columns: [order_id], to_columns: [id], cardinality: ManyToOne}
  - {name: item_product, from: order_items, to: products, from_columns: [product_id], to_columns: [id]}
metrics:
  - name: revenue
    type: simple                                # (ext) simple | ratio | derived
    measure: order_items.line_revenue           # (ext)
    filter: "orders.status IN ('completed', 'shipped')"   # (ext) predicate over dataset.field
    description: Net revenue of completed and shipped orders.
    ai_context: {synonyms: [sales, turnover]}
  - {name: order_count, measure: order_items.distinct_orders, filter: "orders.status IN ('completed', 'shipped')"}
  - {name: aov, type: ratio, numerator: revenue, denominator: order_count}
  - {name: cost_of_goods, measure: order_items.line_cost, filter: "orders.status IN ('completed', 'shipped')"}
  - {name: gross_margin, type: derived, expression: revenue - cost_of_goods}
```

Field `expression`s and measure expressions are written in the canonical dialect
(DuckDB, close to ANSI), with optional per-dialect overrides via Ossie's
`nonportable_dialects`. `tags` on fields are descriptive only; governance tags live in
`policies.yaml` (one source of truth for policy).

### 6.4 `policies.yaml`

```yaml
version: 1
defaults:
  row_security: optional          # required | optional | none_by_design
  restricted_tags: [secret]       # columns with these tags are hidden unless unhidden by a grant
column_tags:                      # five-part column patterns ('*' = one part)
  "shop.default.main.customers.email": [pii]
  "*.*.*.*.ssn": [secret]
relation_security:                # make "no row rule" an explicit decision
  "shop.default.main.customers": required
row_rules:                        # named, reusable
  principal_region:
    attribute_equals: {column: region, attribute: region}
roles:
  analyst:
    grants:                       # admission for names the caller writes; most specific wins
      - path: shop
        privileges: [discover, query]
      - path: shop.default.main.products
        privileges: [discover, query]
        columns: {exclude: [unit_cost]}     # denied in raw SQL; listed as 'denied' in describe
      - path: semantic.default.commerce
        privileges: [discover, query]
    masks:                        # data-level, every path, applied at the scan; first match wins
      - name: pii_redacted
        tags: [pii]
        mask: {kind: redact}      # null | redact | hash | partial | band | expression
    row_filters:                  # data-level, every path; all matching filters are AND-ed
      - name: all_regions
        relation: "shop.*.*.*"
        rule: {allow_all: true}   # explicit decision for 'required' relations
    limits: {max_rows: 5000}      # optional per-role overrides
  marketing:
    grants:
      - {path: marketing, privileges: [discover, query]}
      - {path: semantic.default.commerce, privileges: [discover, query]}
      - path: semantic.default.commerce.customers
        privileges: [discover, query]
        columns: {exclude: [id, name, email]}   # model fields: no customer-level slicing
      - {path: semantic.default.commerce.gross_margin, privileges: []}   # explicit deny
    row_filters:
      - {name: region_customers, relation: shop.default.main.customers, rule: {use: principal_region}}
      - name: region_orders       # propagate the parent's rule to children
        relation: shop.default.main.orders
        rule: {via: {column: customer_id, parent: shop.default.main.customers, parent_column: id}}
  admin:
    grants:
      - path: "*"
        privileges: [discover, query, explain_any, audit]
        columns: {allow_restricted_tags: [secret]}
    row_filters:
      - {name: all_rows, relation: "*", rule: {allow_all: true}}
principals:                       # role bindings and attributes for verified subjects
  - {subject: ana, roles: [analyst]}
  - {subject: mo, roles: [marketing], attributes: {region: EMEA}}
  - {subject: ada, roles: [admin, analyst]}   # first role is the default
```

The grant key is `path`, not `on`: YAML 1.1 parsers read a bare `on` key as `true`.
The complete demo project is in [demo/](../demo/).

---

## 7. Governance

### 7.1 Layers

| Layer | Question | Mechanism |
|---|---|---|
| Authentication | Who is calling? | identity resolver; never tool arguments |
| Role | As which role? | exactly one active role per call, chosen from the principal's roles |
| Admission | May this role name this object? | grants over the namespace tree, deny by default |
| Columns | Which columns can it read, and how? | grant column rules (SQL path), restricted tags, masks |
| Rows | Which rows? | typed row-rule primitives compiled to predicates |
| Read-only | Can anything be changed? | guard allow-list + read-only sessions + read-only DB roles |
| Limits | How much? | rows, bytes, time, concurrency, fragment caps |
| Audit | What happened? | one JSONL record per call |

### 7.2 Identity and the active role

Identity comes only from the transport: a bearer token (`StaticToken`), a trusted proxy
header guarded by a shared secret, or a local identity fixed when the CLI or stdio
server starts (`identity.allow_local`, audited as `local`). Roles, groups and attributes
come from `policies.yaml` `principals` for the verified subject; an unbound subject has
no roles and is denied everything.

**One active role per call** (the `role` argument, default the principal's first role).
Grants, masks and row rules are evaluated for that role only; nothing ever merges across
roles. This removes a known trap in union-of-roles models, where a role that grants
unmasked access silently cancels another role's mask. A person who needs a wider view
switches role explicitly, and the audit log records which role answered.

### 7.3 Admission grants

- A grant has a `path` (`*` or a namespace prefix) and a list of privileges:
  `discover`, `query`, `explain_any`, `audit`. `query` implies `discover`.
- **The most specific covering grant decides** (longest path). A narrower grant can
  therefore remove privileges; `privileges: []` is an explicit deny for a subtree.
- **Deny by default**: no covering grant, no privilege. A node is discoverable when its
  own decision allows `discover` or any descendant is discoverable (so listings show the
  ancestors of what you may see).
- **Listing is broader than querying.** `discover` without `query` shows an object
  (verdict `discover_only`) and its queries fail with RELATION_DENIED.
- Hidden objects never appear in listings, search, candidates or hints: references to
  them fail as UNKNOWN_* exactly like names that do not exist.
- Admission applies to the **names the caller writes**: physical relations in SQL mode;
  metrics and the datasets of used dimensions and filters in semantic mode. A grant's
  `columns` rules restrict the raw columns (SQL mode) or the model fields (semantic
  mode) under it; an excluded column stays discoverable (`access: denied`) and raises
  COLUMN_DENIED when named, and star expansion leaves it out (only the columns a caller
  writes are admitted, so `SELECT *` over a relation with a denied column succeeds).
- **Exclusions follow join keys.** A model relationship joins two fields by equality, so
  they carry the same values: excluding `customers.id` while `orders.customer_id` stayed
  readable would hand the key back. A role's field exclusions are therefore closed over
  the model's relationships in both directions (`warded.policy.keys`); `govern`,
  `explain_grants` and `describe_relation` all use the closed set, and lint reports each
  key the closure adds (POLICY_KEY_EXPOSED) so the policy can say it explicitly. Raw SQL
  has no declared foreign keys: lint reports a column that a model relationship joins
  to a denied column, and it stays readable until the policy excludes it.
- **Source gate** for raw SQL: a role may reference a source in SQL only if some grant
  allows `query` on a physical relation in it. Failing the gate in cross-source SQL, or
  naming another source in a pinned call, raises CROSS_SOURCE_DENIED, but only for a
  source the role can discover: a hidden source fails like one that does not exist
  (UNKNOWN_RELATION), so the refusal never confirms it. SQL is a capability
  of the source, whatever the SQL names: a pinned call on a source the role may only
  discover fails with RELATION_DENIED before parsing, so `SELECT 1` cannot use a backend
  the role may not query.

### 7.4 Data policies: masks, row rules, restricted tags

Data policies attach to **physical relations** and apply on **every path**: raw SQL,
cross-source SQL and semantic queries (marketing reads shop revenue only through
metrics, and the EMEA rules still apply to those scans).

**Masks** are applied *at the scan*: the governed select projects `mask(col) AS col`, so
filters, joins, sorts, groups, windows and aggregates all see the masked value. That is
what makes `WHERE email LIKE 'a%'`, `ORDER BY email`, `length(email)`, `hex(email)` and
error-oracle tricks return exactly what they would return on a table whose emails were
replaced. Kinds: `null`, `redact` (constant, default `***`), `hash` (hex SHA-256:
pseudonymous and joinable, guessable for low-entropy values: use `redact` for secrecy),
`partial` (keep the last N characters of values longer than N; shorter values become
the bare replacement), `band` (numeric bucket), `expression` (operator SQL over
`{column}`). Rules match by five-part column pattern or by governance tag; first match
wins. Output columns derived from a masked input are flagged `masked` via lineage.

**Row rules** compile to canonical predicates over raw columns:

| Primitive | Predicate |
|---|---|
| `attribute_equals: {column, attribute}` | `column = 'v'`, or `IN (...)` for a list attribute |
| `subject_equals: {column}` | `column = '<subject>'` |
| `group_in: {column}` | `column IN (<groups>)` |
| `via: {column, parent, parent_column}` | `column IN (SELECT parent_column FROM <parent, governed by its own rule>)` |
| `sql: "<predicate with :name placeholders>"` | parsed; placeholders bound as literals |
| `allow_all: true` / `deny_all: true` | no predicate / `FALSE` |
| `any_of: [...]`, `all_of: [...]`, `use: <name>` | OR / AND / named rule; an empty list is `FALSE` (fails closed, lint warns) |

Rules worth stating: values are bound as SQLGlot literals, never formatted into text;
**every attribute a rule uses is required**: a missing attribute denies the call
(ATTRIBUTE_MISSING) instead of binding empty and matching empty columns; an empty list
attribute yields `FALSE` (sees nothing, explained as verdict `no_rows`); administrators
see everything through an explicit `allow_all` rule, not a code bypass; `via` rules stay
within one source and lint rejects cycles. A `via` child row is visible only when its key
matches a visible parent row: children of filtered parents, orphan rows and rows with a
NULL key are all removed (the `IN` semantics above, and exactly what the governance
eval's policy oracle checks). A relation whose stance is `required` with
no matching rule for the role is denied (ROW_POLICY_MISSING), so "no row security" is
always a decision. Policy predicates read raw columns internally (a `via` key may itself
be masked for the caller).

**Restricted tags** (default `secret`) hide a column completely (not discoverable,
UNKNOWN_COLUMN on use) unless a grant lists the tag in `allow_restricted_tags`.

### 7.5 `govern`: the single enforcement point

`PolicyEngine.govern(ctx, bound) -> GovernedQuery`:

1. **Admit** every `bound.requested` object (section 7.3); in SQL mode re-check the
   source gate for the pinned source (even with no scans) and for every scan (defence in
   depth behind the service and the binder), and check the structure: every table is a
   scan reference with a ref, or a CTE source in its own scope with a reserved name.
2. **Scan policies**: for every scan, `scan_policy(ctx, relation, path)` gives visible,
   denied and hidden columns, masks and the AND of matching row rules.
3. **Qualify** the bound AST against the governed schema (each scan's visible columns):
   stars expand to visible columns only; an explicit reference to a denied column raises
   COLUMN_DENIED; to an unknown or hidden column, UNKNOWN_COLUMN with candidates.
4. **Rewrite**: build each governed select
   `SELECT <col | mask(col) AS col, ...> FROM <backend_name> [WHERE <row predicate>]`.
5. **Lineage**: compute each output column's inputs; flag outputs touched by masks.
6. **Seal** and return.

### 7.6 Semantic path versus SQL path

| | SQL path | Semantic path |
|---|---|---|
| Admission on | physical relations named in SQL | metrics + datasets of used fields |
| Grant `columns` rules apply to | raw columns | model fields |
| Source gate | yes | no (the metric is the governed access path) |
| Masks, row rules, restricted tags | yes | yes |

So the demo analyst cannot `SELECT unit_cost` but can query `gross_margin`, and
marketing cannot read `shop` tables but can query `revenue`, which is still filtered to
EMEA through the propagated row rules.

### 7.7 Explaining access

- `explain_grants(object?, principal?)` answers in the caller's terms with a verdict:
  `allowed`, `allowed_filtered`, `no_rows`, `discover_only`, `denied`, `not_configured`,
  `row_rule_missing`, `attribute_missing`; the matched grant; per-column access (clear,
  masked, denied; hidden columns only counted); each row rule as a tree with every
  leaf's bound value and result. `roles_that_allow` appears only for callers with `audit`
  or `explain_any`. Explaining another principal needs `explain_any` and is audited with
  `on_behalf_of`.
- `audit_grants(path)` (needs `audit`) is the who-can-see-what register: per role and
  grant, privileges, principals, excluded and masked columns, row rules and risk flags
  (`wildcard_grant`, `allow_all_rows`, `unmasked_tagged_column`,
  `restricted_tag_allowed`, `no_row_rule`, `view_exposed`), plus lint findings.
- `warded check` runs the policy linter (dangling grants and rules, unknown rule columns,
  `via` cycles or cross-source parents, `required` relations without rules, wildcard
  grants, unmasked `pii` columns, keys that join to an excluded field, grant `columns`
  naming no column (a dangling exclude is a silent exposure after a rename), rules that
  cannot compile, duplicate grants, principals missing an attribute their rules need)
  against the live catalog; errors fail startup.
- A call that needs a privilege the role lacks (`explain_any` to explain for someone
  else, `audit` for `audit_grants`) fails with PRIVILEGE_DENIED (family AUTH).
- `explain_query` shows only what the caller may discover. A scan that reads a relation
  the caller cannot discover (a metric's physical tables, a `via` rule's parent) keeps
  its row rule names but not its SQL, predicate or backend names; the relation is shown
  as the model dataset that reads it, and lineage names dataset fields. Result warnings
  follow the same rule. Source names stay visible (results say where a query ran).
  Callers with `explain_any` see everything.

### 7.8 Audit log

One JSON line per tool call (`src/warded/audit/events.py`), success or failure,
including discovery and explain calls: time, query id, surface, tool, subject, active
role and auth method, outcome, error code/family/stage, mode, pinned source, SQL
fingerprint (`sha256:` over the parsed SQL with literals removed; for a known caller's
SQL refused before or by the guard, `sha256-tokens:` over its tokens, so blocked
attempts are searchable too; `sha256-raw:` over SQL that cannot be tokenized, is longer
than `max_sql_chars`, or comes from a caller whose credentials were refused, which is
never tokenized; `sha256-body:` over an HTTP request body that was never parsed),
caller SQL with literals redacted by default, semantic request shape (metrics, dimensions, filter fields, grain;
no values), objects named, physical relations scanned (recorded **before**
authorization, so probing shows), columns, unresolved names (semantic-layer misses),
row rules and masks applied, fragments with row counts and timings, rows returned,
truncated, cached, duration and config version. Never recorded: result rows,
credentials, tokens, cursor contents. When `audit.required` is true (default) a call
whose record cannot be written fails and returns nothing. Requests refused before a tool
runs are recorded too (on REST and MCP over HTTP: no credentials, a wrong token, a body
or headers over the size limits, a body that is not a JSON object or holds too many
values, an unknown argument). A refused request's body is fingerprinted by its bytes
(`sha256-body:`) unless the caller is known and its arguments were parsed, when its SQL
is fingerprinted from its tokens. On MCP over HTTP a refusal made before the SDK read
the request is recorded with the endpoint's path (`/mcp`) as its tool. Requests that
reach no tool (unknown paths, the health endpoints) are not audited.

---

## 8. Semantic layer

### 8.1 Model format and Ossie

Apache Ossie (formerly OSI) is the interchange format, not the authoring format: it has
datasets, fields, relationships and metric expressions but no time grains, metric types
or policies. warded's model files keep Ossie's names and nesting and add the extensions
in section 6.3. `warded models export` writes a valid Ossie 0.3 document (measures become
dataset-scoped metrics, metrics become model-scoped expressions, every extension goes to
`nonportable_extensions[vendor_name=warded]` so the round trip is lossless);
`warded models import` reads Ossie documents, including dbt's `osi_document.json`.

### 8.2 Concepts

- **Dataset**: one physical relation with typed, described fields (optionally
  calculated), a primary key, and optional `default_time_dimension`.
- **Measure**: a named aggregate over one dataset (may read fields of datasets reachable
  many-to-one). `additive` is inferred: SUM and COUNT (not DISTINCT) are additive.
- **Metric**: `simple` (one measure plus an optional filter), `ratio`
  (numerator / denominator metrics, rendered `CAST(n AS DOUBLE) / NULLIF(d, 0)`) or
  `derived` (arithmetic over metrics).
- **Time grains**: `day`, `week` (Monday start), `month`, `quarter`, `year`; truncated
  values are the period start date (`YYYY-MM-DD`).

### 8.3 Query shape

```json
{
  "metrics": ["revenue", "order_count"],
  "dimensions": ["orders.order_date", "customers.region"],
  "time_grain": "month",
  "filters": [{"field": "orders.order_date", "op": "between", "value": ["2025-01-01", "2025-12-31"]}],
  "order_by": [{"field": "orders.order_date", "direction": "asc"}],
  "limit": 100
}
```

Filter ops: `=`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not_in`, `between` (inclusive),
`like`, `not_like`, `is_null`, `is_not_null`. Filters are AND-ed and always combine with
the role's row rules, so they can only narrow (a marketing filter `region = 'AMER'`
returns zero rows, not an error).

### 8.4 Compilation

1. Resolve metrics (one model), expand ratio/derived metrics to simple inputs.
2. Group simple metrics into **legs** by base dataset.
3. Per leg, find join paths from the base dataset to every dataset a dimension, filter,
   measure or metric filter needs: breadth-first over relationships following ManyToOne
   and OneToOne only. OneToMany would fan out: FANOUT_RISK. No path: NO_JOIN_PATH. Two
   shortest paths: AMBIGUOUS_JOIN_PATH. Joins are LEFT JOINs.
4. Per leg: `SELECT <dims>, <aggregates> FROM <scan refs> ... WHERE <filters> GROUP BY <dims>`,
   time dimensions truncated to the grain.
5. One leg: compute ratio/derived metrics in the same select. Several legs: one CTE per
   leg, FULL OUTER JOIN on all dimension columns with null-safe equality, `COALESCE(x, 0)`
   for additive measures (NULL otherwise), ratio/derived metrics on top. Each leg
   aggregates to the shared grain before the join, so double counting is impossible.
6. ORDER BY (default: dimensions ascending), then `limit`. Output columns are named as
   requested: `revenue`, `customers.region`, `orders.order_date__month`.

Example, ROAS by channel for the marketing role (`metrics: [roas]`,
`dimensions: [campaigns.channel]`): leg 1 aggregates attributed revenue (order lines in
SQLite joined to attribution in DuckDB), leg 2 aggregates spend (DuckDB). Each physical
read is a governed scan, so the EMEA rules apply to campaigns, spend, attribution,
customers, orders and order lines alike. The planner pushes each single-source leg CTE to
its backend and joins legs in the federation engine.

---

## 9. Planning and execution

### 9.1 Connectors: native drivers plus SQLAlchemy; ADBC later

| Backend | Driver | Read-only and limits on every connection |
|---|---|---|
| SQLite | stdlib `sqlite3` | `mode=ro` URI; `PRAGMA query_only=ON`; authorizer allowing only SELECT/READ/FUNCTION/RECURSIVE; no extension loading; `setlimit` on length and attached DBs; progress-handler deadline; UDF `warded_sha256` |
| DuckDB | `duckdb` | `read_only=True`; `enable_external_access=false`; no extension autoload/install; `memory_limit`, `threads`; then `lock_configuration=true`; interrupt-based timeout |
| Postgres | SQLAlchemy + psycopg 3 | `default_transaction_read_only=on`; `BEGIN READ ONLY`; `statement_timeout` |
| MySQL | SQLAlchemy + PyMySQL | `SET SESSION TRANSACTION READ ONLY`; `max_execution_time` |
| Snowflake / BigQuery / Databricks | SQLAlchemy dialect extras | statement timeouts, byte caps; a read-only role is the documented requirement |

**Why this split, and not SQLAlchemy or ADBC everywhere.** The embedded engines expose
the strongest read-only hooks only through their native drivers (SQLite's authorizer,
DuckDB's `lock_configuration`), and need no extra dependency. For networked databases,
SQLAlchemy 2.0 Core gives pooling, URL handling and maintained dialect packages for
every target (built-in Postgres/MySQL; `snowflake-sqlalchemy`, `sqlalchemy-bigquery`,
`databricks-sqlalchemy`), with per-dialect hardening on each new DBAPI connection. ADBC
returns Arrow without row conversion, but agent-sized results do not need it and driver
maturity varies by maintainer (Arrow project, ADBC Driver Foundry, vendors), so it is
future work behind the same `Connector` protocol. Connectors receive rendered SQL, run
it with `exec_driver_sql` or the native cursor, stream with bounded `fetchmany`, and
never parse or rewrite SQL (a contract test forbids importing SQLGlot in connectors).

### 9.2 Planner

1. Verify the seal, then check that every table is a governed scan reference or a CTE
   in its own scope (the seal proves the query is unchanged since govern, not that it is
   fully bound).
2. **Single source** (the common case): inline governed scans, paginate the outermost
   query, render in the source dialect: one fragment, pushed down whole. SQL written in
   the canonical dialect (unpinned SQL, semantic queries) is pushed down whole only if
   every function it renders to exists on the source (SQLite's built-ins are tracked);
   otherwise it runs in the federation engine, or fails with FUNCTION_DENIED where the
   source may not federate. The same holds for constructs the source cannot run
   (LATERAL, whole-row references, POSITIONAL and ASOF joins, BY NAME set operations,
   GROUP BY ALL and others, per dialect) and for SQL that SQLGlot cannot render for the
   source: they run in the federation engine, or fail with UNSUPPORTED_SQL where the
   source may not federate. On SQLite, scans that mask, deny or hide columns are read
   `NOT INDEXED`: a covering index on a masked column would otherwise order rows by the
   raw values.
3. **Cross-source** (federation enabled and allowed by every source): (a) every
   non-recursive CTE whose scans all come from one source becomes one fragment
   (semantic legs and per-source aggregates are pushed down whole); (b) each remaining
   scan becomes `SELECT <needed columns> FROM (<governed scan>) AS a WHERE <conjuncts
   that touch only this scan>` (none below a RIGHT, FULL, ASOF or POSITIONAL join, where
   filtering one side first would change the result); (c) the remainder runs in DuckDB
   over tables `f1`, `f2`,
   ... Predicates pushed into a fragment read the governed output, so they cannot widen
   access. Every cross-source fragment is capped at `fragment_max_rows`; a breach names
   the fragment and suggests filtering or a per-source CTE (FRAGMENT_TOO_LARGE).

### 9.3 Federation engine

A fresh in-memory DuckDB per cross-source query: external access off, no extension
autoload, memory limit and threads from `federation`, then `lock_configuration`.
Fragments are loaded as typed tables (Arrow when `pyarrow` is importable, else batched
inserts). Out-of-memory fails the query (RESULT_TOO_LARGE). The engine runs inside the
sandbox worker (9.7), where its memory limit is at most half of `max_memory_mb` and it
spills only into the worker's private directory (never DuckDB's default `.tmp` in the
working directory), within its share of `max_spill_mb`.

### 9.4 Limits and timeouts

| Limit | Default | On breach |
|---|---|---|
| explicit LIMIT/OFFSET | non-negative integer literals; LIMIT <= `max_rows` | LIMIT_EXCEEDED |
| rows across pages | `max_rows` 10,000 | result stops; `annotations.truncated` with `truncated_reason: max_rows`, `next_cursor` null |
| page bytes | `max_page_bytes` 1 MB | page shortened; `has_more` and a cursor (never silent, so not truncation) |
| functions | a per-dialect allow-list of reviewed functions (`warded.sql.functions`); every other function, typed or not, is refused; rendered backend SQL is parsed again and refused if it holds a row generator or table function | FUNCTION_DENIED (guard, render) |
| query shape | at most 100 CTEs, 200 set operations and 256 query blocks; nesting too deep to analyse | LIMIT_EXCEEDED (guard) |
| built values | defence in depth, not the guarantee (that is the worker memory limit below): every value a query builds, followed through CTEs, derived tables, set operations and subqueries (`warded.sql.sizes`), is bounded at 1,000,000 characters from literals (`MAX_SIZED_ARGUMENT`) and 10,000 copies of values read (`MAX_DATA_UNITS`); builders add or multiply their inputs' bounds; an aggregate multiplies both parts of what one row contributes by 1,000 rows per group, so an aggregate of an aggregate counts 1,000,000 copies; format strings are parsed completely (printf with positional arguments and every flag, and `{}` format specs); a value that grows in every step of a recursive CTE, a product of two data-dependent sizes, string or list aggregates over a window, a format string the parser cannot read and any function without a size rule are refused; sizes and format strings must be literals | LIMIT_EXCEEDED (guard) |
| single value | `max_value_bytes`, checked on every value fetched from a source or the federation engine, and again when shaping | RESULT_TOO_LARGE |
| statement time | `statement_timeout_s` 30 s, or the role's lower limit, passed to every connector call (backend setting + watchdog) | TIMEOUT |
| end-to-end time | `request_timeout_s` 60 s, from the moment the call enters the service (before its identity is resolved and its SQL recorded) to the answer; starting a worker counts against it; with the sandbox on, the server stops the worker 0.5 s after the deadline, whatever stage it is in (start, guard, bind, plan, execute) | TIMEOUT (`details.stage: request` when the time ran out before the call could start, `sandbox` when the worker was stopped or could not start in time) |
| worker memory | `max_memory_mb` 1,024 per worker (sandbox on, Linux): resident memory checked every 10 ms, while the worker starts and while it runs a call | RESULT_TOO_LARGE (`details.limit: max_memory_mb`); INTERNAL_ERROR while starting |
| spill disk | `max_spill_mb` 1,024 per worker, split evenly over the DuckDB databases it can open (each DuckDB source, one federation engine), in its private directory; no spilling outside workers | RESULT_TOO_LARGE |
| request body | `max_request_bytes`, default the larger of 1 MiB and 8 x `max_sql_chars` (REST and MCP over HTTP), checked before the body is read | HTTP 413, closing the connection; INVALID_REQUEST with `details.limit: max_request_bytes` (on MCP over HTTP inside a JSON-RPC error) |
| request values | `max_request_values` 10,000 JSON values per body (REST and MCP over HTTP; an array element counts one, an object member two), counted on its bytes before it is parsed; a body without valid credentials is never parsed | HTTP 400, INVALID_REQUEST with `details.limit: max_request_values` |
| HTTP connections | `server.max_connections` 64 open connections (idle keep-alive ones included) or requests in progress; request line and headers 16 KiB | HTTP 503; HTTP 400 from h11 while the head is incomplete, 431 (INVALID_REQUEST, `details.limit: max_header_bytes`) once it is whole |
| reply size | 256 MiB of JSON per call from a worker | RESULT_TOO_LARGE (`details.limit: reply_bytes`) |
| concurrency | 8 global, 4 per principal | BUSY with `retry_after_s` |
| cross-source fragment | `fragment_max_rows` 100,000 | FRAGMENT_TOO_LARGE |
| federation memory | `memory_limit_mb` 512, at most half of `max_memory_mb` in a worker | RESULT_TOO_LARGE |
| DuckDB source memory | the source's `memory_limit_mb`, at most half of `max_memory_mb` in a worker | RESULT_TOO_LARGE |
| SQL length | `max_sql_chars` 100,000 | INVALID_REQUEST |

Recursive CTEs are allowed; timeouts, row caps and the worker memory limit bound them,
and the guard refuses one that grows a value in every step. Retries happen only for
idempotent reads on SOURCE_UNAVAILABLE, bounded and jittered.

### 9.5 Pagination and cursors

Each page re-runs the query (or hits the cache) with `LIMIT page_size + 1 OFFSET n` on
the outermost query, so the probe row reveals `has_more` and its ORDER BY still applies.
Without an ORDER BY, pages are flagged `unordered_pagination`. Cursors are stateless,
as MCP 2026-07-28 requires: `base64url(zlib(json(payload))) + "." + HMAC-SHA256`, where
the payload holds the normalized request, offset, page size, subject, role, config
version and issue time. A cursor replayed by another subject or role is INVALID_CURSOR;
after a config change or `cursor.ttl_s` it is CURSOR_EXPIRED. Passing only `cursor` is
enough to get the next page.

### 9.6 Cache (optional, off by default)

Fragment results keyed on `sha256(source | rendered governed SQL | config version)`.
Row rules and masks are inside the rendered SQL, so different rights produce different
keys without putting identity in the key. Identity and authorization decisions are
never cached. Oversized entries are skipped, never failing the query. Results report
`cached` and `cache_age_s`. With the sandbox on, each worker has its own cache.

### 9.7 Containment (sandbox)

The static checks (guard, size model) are best-effort: two reviews in a row found a
query that built an unbounded value past them. The guarantee that one query cannot take
the server down comes from containment instead.

With `limits.sandbox: true` (the default), the three tools that take a caller's query
(`query_sql`, `query_semantic`, `explain_query`) run in sandbox worker processes: guard,
bind, govern, plan, execute and shape all happen there, and the server only resolves
identity, admits the call, writes the audit record and returns the answer. A helper
process (the zygote, `warded._zygote`) imports warded once and forks workers on request;
each worker gets the loaded configuration, the server's source snapshots and the cursor
key, and answers one call at a time over a Unix socket. Replies are JSON, never pickles.

- **Memory.** The server reads each busy worker's resident memory from `/proc` every
  10 ms and kills the worker above `limits.max_memory_mb` (default 1,024; RESULT_TOO_LARGE
  with `details.limit: max_memory_mb`). Workers set `oom_score_adj` to 1,000, so under
  system memory pressure the kernel picks a worker first, and DuckDB (sources and the
  federation engine) is capped at half of `max_memory_mb` inside workers.
  `RLIMIT_AS` is not used: DuckDB reserves about 8 GB of address space per database at
  start, so any useful address-space limit stops it from opening (DECISIONS 6).
- **Time.** The server kills a worker still busy 0.5 s after the call's deadline
  (`request_timeout_s`, counted from the moment the call entered the service): TIMEOUT
  with `details.stage: sandbox`. This covers analysis as well as execution: a
  45,000-item IN list that takes 3.3 s to analyse is stopped at the deadline. Starting a
  worker counts too: waiting for the zygote, the fork and the worker building its
  components end at the deadline plus the grace, under the memory watchdog.
- **Crashes.** A worker that dies for any other reason ends the call with
  INTERNAL_ERROR. In every case the next call gets a fresh worker; the server is not
  affected. An idle worker that died (the kernel's OOM killer picks workers first) is
  replaced before it is given a call.
- **Disk.** DuckDB spills only in workers, each into a private directory (mode 0700)
  under the process's runtime directory (`warded-*` in the system temporary directory),
  at most `max_spill_mb` per worker, split evenly over the DuckDB databases it can open;
  everywhere else DuckDB's `temp_directory` is empty, so nothing is written beside a
  source database or in the working directory. While the server runs, it removes a
  worker's directory once the worker has exited, however the worker stopped (recycled,
  stopped at a limit, killed by anything else), and `close()` waits for that. The
  runtime directory is removed when the last sandbox closes; if the server dies, the
  zygote stops the workers still running and removes it. If the zygote is killed with
  the server (a container stop, a cgroup out-of-memory kill), nothing is left to clean
  up: the runtime directory holds an owner lock (`owner.lock`, an exclusive `flock` the
  server holds while the directory is in use, naming its pid and start time), and the
  next process to open a sandbox removes every `warded-*` directory of its user whose
  lock nobody holds.
- **Pool.** Workers are started on demand and kept while idle; admission (8 calls at
  once by default) bounds how many exist, so the worst case is `max_concurrent_queries`
  x `max_memory_mb` of worker memory while all are busy. A worker is retired after a call
  that leaves it above a quarter of `max_memory_mb` (at least 128 MiB) and after 1,000
  calls, so idle workers hold at most `max_concurrent_queries` x 256 MiB with the
  defaults. Measured on the demo: 50 MiB after a SQLite call, 92-102 MiB after DuckDB and
  cross-source calls, 116 MiB after a 1.6M-row DuckDB DISTINCT. Size
  `max_memory_mb`, `max_concurrent_queries` and `max_spill_mb` together.
- **Zygote.** One per server process, started with the first sandbox and stopped when
  the last one closes (`Warded.close()`); `keep_zygote()` keeps it across services
  opened one after another.
- **Overhead.** Measured on the demo: about 0.2-0.4 ms per call (median, warm worker),
  about 35 ms to start a worker, and the zygote's import (about 0.2 s) once at server
  start.
- **Scope.** Containment is about resources, not privilege: workers run as the same
  user with the same file access as the server. The read-only layers (12.2) are what
  stop writes. The metadata tools (listing, describe, search, `explain_grants`,
  `audit_grants`) run no caller SQL and stay in the server.
- **Platforms.** The sandbox needs `fork` and Unix sockets (Linux, macOS); memory is
  measured only where `/proc` exists (Linux). Elsewhere the server logs a warning and
  enforces only the deadline, and on platforms without `fork` `limits.sandbox: true` is
  a configuration error: set it to false and contain the process another way (a
  container memory limit, for example).

---

## 10. Agent surface

### 10.1 MCP tools

Nine stateless tools, registered in this order, all with `readOnlyHint: true`,
`idempotentHint: true`, `destructiveHint: false`, `openWorldHint: false`, and
`outputSchema` from the contract models. Every input accepts an optional `role`.
Full generated schemas: [docs/schemas/tools/](schemas/tools/).

| Tool | Purpose | Output |
|---|---|---|
| `whoami` | your subject, roles, active role, attributes | `WhoAmIResponse` |
| `list_namespace` | children of a node: sources -> catalogs -> schemas -> relations (kind-tagged) | `ListNamespaceResponse` |
| `describe_relation` | columns/fields with your access, keys, relationships, measures, metric definition, dimensions | `RelationDescription` |
| `search_glossary` | BM25 over names, descriptions, synonyms (optional) | `SearchGlossaryResponse` |
| `query_semantic` | metrics x dimensions x filters x grain | `QueryResult` |
| `query_sql` | guarded SQL, pinned (`source`) or cross-source | `QueryResult` |
| `explain_query` | generated SQL per source, policies applied, lineage; no execution (relations you cannot discover are redacted, section 7.7) | `ExplainQueryResponse` |
| `explain_grants` | why you can or cannot see an object | `GrantExplanation` |
| `audit_grants` | who can see what (needs `audit`) | `AuditGrantsResponse` |

Input schemas (compact; `role` omitted from each for brevity; generated files are
normative):

```json
{
  "whoami":            {"type": "object", "properties": {}},
  "list_namespace":    {"type": "object", "properties": {
      "path": {"type": "string", "default": ""},
      "kind": {"enum": ["table", "view", "model", "metric"]},
      "search": {"type": "string", "maxLength": 200},
      "page_size": {"type": "integer", "minimum": 1, "maximum": 500},
      "cursor": {"type": "string"}}},
  "describe_relation": {"type": "object", "required": ["name"], "properties": {
      "name": {"type": "string", "minLength": 1, "maxLength": 1000},
      "detail": {"enum": ["concise", "detailed"], "default": "concise"}}},
  "search_glossary":   {"type": "object", "required": ["query"], "properties": {
      "query": {"type": "string", "minLength": 1, "maxLength": 500},
      "kinds": {"type": "array", "items": {"enum": ["table", "view", "model", "metric", "field"]}},
      "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}}},
  "query_semantic":    {"type": "object", "properties": {
      "metrics": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
      "dimensions": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
      "filters": {"type": "array", "maxItems": 50, "items": {"type": "object", "required": ["field", "op"],
        "properties": {"field": {"type": "string"},
          "op": {"enum": ["=", "!=", "<", "<=", ">", ">=", "in", "not_in", "between", "like", "not_like", "is_null", "is_not_null"]},
          "value": {}}}},
      "time_grain": {"enum": ["day", "week", "month", "quarter", "year"]},
      "order_by": {"type": "array", "items": {"type": "object", "required": ["field"],
        "properties": {"field": {"type": "string"}, "direction": {"enum": ["asc", "desc"]}}}},
      "limit": {"type": "integer", "minimum": 1},
      "page_size": {"type": "integer", "minimum": 1, "maximum": 1000},
      "cursor": {"type": "string"}},
      "description": "metrics required unless cursor is set"},
  "query_sql":         {"type": "object", "properties": {
      "sql": {"type": "string", "maxLength": 100000},
      "source": {"type": "string"},
      "page_size": {"type": "integer", "minimum": 1, "maximum": 1000},
      "cursor": {"type": "string"}},
      "description": "sql required unless cursor is set"},
  "explain_query":     {"type": "object", "properties": {
      "semantic": {"$ref": "#/query_semantic without page_size/cursor"},
      "sql": {"type": "string"}, "source": {"type": "string"}},
      "description": "exactly one of semantic or sql"},
  "explain_grants":    {"type": "object", "properties": {
      "object": {"type": "string"}, "principal": {"type": "string"}}},
  "audit_grants":      {"type": "object", "properties": {"path": {"type": "string", "default": ""}}}
}
```

`QueryResult` (output of both query tools):

```json
{
  "query_id": "6f1c...",
  "columns": [{"name": "orders.order_date__month", "type": "Date", "masked": false},
              {"name": "revenue", "type": "Decimal", "masked": false}],
  "rows": [["2026-01-01", 41233.5], ["2026-02-01", 38870.25]],
  "page": {"offset": 0, "page_size": 100, "returned": 2, "has_more": false,
           "next_cursor": null, "total_rows": 2},
  "annotations": {"truncated": false, "max_rows": 1000, "filtered": true,
                  "row_rules_applied": ["region_customers", "region_orders", "region_order_items"],
                  "masked_columns": [], "cached": false, "federated": false,
                  "sources": ["shop"], "unordered_pagination": false, "warnings": []},
  "next_steps": [{"tool": "explain_query", "arguments": {"semantic": {"metrics": ["revenue"]}},
                  "why": "See the SQL and row rules behind this answer."}]
}
```

Errors from caller mistakes are tool results with `isError: true`, `structuredContent`
= `ErrorDetail` and a one-line text copy; only INTERNAL_ERROR uses the JSON-RPC error
channel. Retired tools answer TOOL_RETIRED with `details.replacement`.

Hints in payloads: list and describe responses carry up to three `next_steps`, generated
by the server, never suggesting a call the role would be refused (agents cache tool
descriptions, so prose alone goes stale).

Transports: stdio (local identity fixed at launch) and Streamable HTTP
(`stateless_http=True`, `json_response=True`, bearer token per request). Tool handlers
are async and run the core in a worker thread. Over Streamable HTTP, warded's own gate
sits in front of the SDK, with the limits of 10.2: every request but `/healthz` (the MCP
endpoint, `initialize` and `tools/list` included, and unknown paths, which get 401
before 404) reaches the SDK only with credentials that resolve (else 401 with
`WWW-Authenticate: Bearer`; its body is hashed for the audit record, never parsed), a
body within `max_request_bytes` (else 413, closing the connection) and
`max_request_values` (else 400), and headers within 16 KiB (else 431). The gate does not
decide which paths are the endpoint: `/mcp%0A` reaches the router as `/mcp\n`, which
its `^/mcp$` still matches, so an exact comparison would let it pass. Refusals are
JSON-RPC errors with `id` null and the `ErrorDetail` as `data`; those of requests the
SDK's endpoint route matches are audited with its path as the tool.

### 10.2 REST

Same models, prefix `/v1`: `GET /whoami`, `GET /namespace`, `GET /relations/{name}`,
`GET /search`, `POST /query/semantic`, `POST /query/sql`, `POST /explain/query`,
`POST /explain/grants`, `GET /audit/grants`, plus unauthenticated `GET /healthz` and
`GET /readyz`, which answer only `{"status": "ok"}` (503 `unavailable` when not ready):
no source names, statuses or config version. GET tools take their request fields as
query parameters. Errors return `ErrorDetail` with the code's HTTP status and
`Retry-After` where relevant. OpenAPI is generated by FastAPI from the same models,
including every GET route's parameters.

Before any route runs, a request line with headers over 16 KiB is refused with 431
(INVALID_REQUEST, `details.limit: max_header_bytes`), and a body larger than
`limits.max_request_bytes` with 413 (INVALID_REQUEST, `details.limit:
max_request_bytes`): at once when `Content-Length` declares it, else as soon as the bytes
read pass the limit; the connection is closed, so the rest is never read. Credentials are
checked from the headers before a body is read: a request without valid credentials is
UNAUTHENTICATED whatever its body holds, and its body is never parsed or tokenized; it
is read in chunks, within the limit, only to hash it for the audit record
(`sha256-body:`). A known caller's body is counted on its bytes before it is parsed (the
`[`, `{`, `,` and `:` outside strings, `warded.surfaces.serving.json_values`): above
`limits.max_request_values` it is INVALID_REQUEST (`details.limit: max_request_values`)
and is not parsed. Bodies are parsed as UTF-8 only, one at a time on the event loop.
Every such refusal on a tool route is audited. The server runs uvicorn with the h11
parser (which answers 400 to a request line with headers still incomplete after 16 KiB)
and at most `server.max_connections` open connections; MCP over Streamable HTTP has the
same limits, from warded's gate (10.1).

### 10.3 CLI

`warded [-c warded.yaml] [--as SUBJECT] [--role ROLE] [-o table|json|csv] COMMAND`:
`check`, `whoami`, `ls`, `describe`, `search`, `sql`, `semantic`, `explain sql|semantic`,
`grants`, `audit-grants`, `serve mcp|rest`, `models export|import`,
`eval semantic|governance`. Exit codes: 0 ok, 1 caller error, 2 usage or not
implemented, 3 config invalid, 4 source unavailable or timeout, 70 internal.

---

## 11. Error catalog

Wire format (`ErrorDetail`, identical on every surface):

```json
{"code": "AMBIGUOUS_NAME", "family": "RELATION_DENIED", "stage": "resolve",
 "message": "Name 'orders' matches 2 relations.",
 "hint": "Qualify the name with one of the candidates.",
 "candidates": ["shop.default.main.orders", "semantic.default.commerce.orders"],
 "position": {"line": 1, "col": 15, "start": 14, "end": 20},
 "retryable": false, "retry_after_s": null, "query_id": "6f1c...", "details": {}}
```

Codes are stable (a contract test snapshots them). Families are coarse buckets; the
eight guardrail families of the attack corpus are families with the same names, and
each has a same-named code.

| Code | Family | Stage | HTTP | When / fix |
|---|---|---|---|---|
| INVALID_REQUEST | INVALID_REQUEST | request | 400 | arguments fail the schema |
| INVALID_CURSOR | INVALID_REQUEST | request | 400 | cursor altered, or from another subject/role/tool |
| CURSOR_EXPIRED | INVALID_REQUEST | request | 410 | config changed or TTL passed: re-run |
| TOOL_RETIRED | INVALID_REQUEST | request | 410 | use `details.replacement` |
| UNAUTHENTICATED | AUTH | authenticate | 401 | no valid credentials |
| ROLE_NOT_ASSIGNED | AUTH | authenticate | 403 | `role` not among yours (or you have none) |
| BUSY | UNAVAILABLE | admit | 429 | concurrency budget full; retryable |
| PARSE_ERROR | PARSE_ERROR | guard | 400 | unparsable, ambiguous statement boundary, control characters, reserved prefix |
| UNSUPPORTED_SQL | PARSE_ERROR | guard | 400 | valid SQL this layer cannot run or transpile, including `COLUMNS(...)` (columns chosen by pattern at the backend cannot be governed by name) |
| MULTI_STATEMENT | MULTI_STATEMENT | guard | 400 | more than one statement |
| WRITE_DENIED | WRITE_DENIED | guard | 403 | DML, DDL, session or command statements, SELECT INTO, locking |
| FUNCTION_DENIED | FUNCTION_DENIED | guard | 403 | function not on the dialect's reviewed allow-list (default deny), a row generator or table function, also when it appears only in the rendered backend SQL; or a function the executing source lacks when the query cannot move to the federation engine |
| LIMIT_EXCEEDED | LIMIT_EXCEEDED | guard | 400 | LIMIT/OFFSET not a literal, LIMIT above `max_rows`, a value the query builds above the size bound or whose size cannot be bounded, too many CTEs, set operations or query blocks, or nesting too deep to analyse (`details.limit` names which) |
| UNKNOWN_SOURCE | RELATION_DENIED | resolve | 404 | no visible source of that name |
| UNKNOWN_RELATION | RELATION_DENIED | resolve | 404 | no visible relation (includes system tables, file paths) |
| UNKNOWN_COLUMN | COLUMN_DENIED | resolve | 404 | no visible column |
| AMBIGUOUS_COLUMN | COLUMN_DENIED | resolve | 409 | an unqualified column two visible sources share: qualify it (`alias.column`) |
| UNKNOWN_METRIC | RELATION_DENIED | resolve | 404 | no visible metric |
| UNKNOWN_DIMENSION | COLUMN_DENIED | resolve | 404 | not a reachable, visible field (a field over a column that restricted tags hide is not visible, and fails exactly like a missing one) |
| AMBIGUOUS_NAME | RELATION_DENIED | resolve | 409 | qualify with a candidate |
| CROSS_SOURCE_DENIED | CROSS_SOURCE_DENIED | resolve | 403 | pinned call reaches another source the role can discover; role may not read a source it can discover in SQL; federation off |
| RELATION_DENIED | RELATION_DENIED | authorize | 403 | visible but not queryable by this role; SQL on a source the role may only discover |
| COLUMN_DENIED | COLUMN_DENIED | authorize | 403 | column or field excluded for this role |
| ROW_POLICY_MISSING | RELATION_DENIED | authorize | 403 | `required` relation, no row rule for the role |
| ATTRIBUTE_MISSING | RELATION_DENIED | authorize | 403 | a row rule needs an attribute you lack |
| PRIVILEGE_DENIED | AUTH | authorize | 403 | the call needs `explain_any` or `audit` |
| INVALID_SEMANTIC_QUERY | SEMANTIC | compile | 422 | inconsistent semantic request |
| INVALID_GRAIN | SEMANTIC | compile | 422 | grain without a time dimension, or not allowed |
| NO_JOIN_PATH | SEMANTIC | compile | 422 | dimension unreachable from a metric |
| AMBIGUOUS_JOIN_PATH | SEMANTIC | compile | 422 | two equally short paths |
| FANOUT_RISK | SEMANTIC | compile | 422 | needs a one-to-many join |
| FRAGMENT_TOO_LARGE | LIMIT_EXCEEDED | execute | 413 | cross-source fragment over cap |
| RESULT_TOO_LARGE | LIMIT_EXCEEDED | execute | 413 | value, row or memory limit, including a sandbox worker stopped above `max_memory_mb` (`details.limit: max_memory_mb`) and a reply above 256 MiB (`reply_bytes`) |
| TIMEOUT | LIMIT_EXCEEDED | execute | 504 | statement or request deadline; a sandbox worker still busy after the deadline is stopped (`details.stage: sandbox`) |
| SOURCE_UNAVAILABLE | UNAVAILABLE | execute | 503 | backend unreachable; retryable |
| SOURCE_ERROR | SOURCE_ERROR | execute | 502 | backend rejected the generated SQL; the caller gets a coarse `details.error_class` (syntax, conversion, binder, permission, backend) and `details.error_id`, never the backend's text (it can quote values or hidden names); the text is logged with the error id |
| CONFIG_INVALID | CONFIG | config | 500 | `warded check` reports the files; also at startup for a cursor key under 32 bytes, or `limits.sandbox` on a platform without `fork` |
| INTERNAL_ERROR | INTERNAL | internal | 500 | server fault, or a sandbox worker that died for another reason; message never shown |

Mapping to the attack corpus families is therefore by `family`, not by code; the
semantic cases' `access_denied` corresponds to families RELATION_DENIED and
COLUMN_DENIED.

---

## 12. Security model and threats

### 12.1 Trust boundaries

- **Untrusted**: everything an agent sends (SQL text, names, filters, cursors, `role`),
  and data values that flow back to the agent.
- **Trusted**: the operator's config files; the warded process; the backends' service
  credentials, which are the **only hard backend boundary**: scope them to read-only
  roles on exactly the exposed objects. Per-person enforcement happens in warded;
  backend permissions are defence in depth.

### 12.2 Layered read-only

1. **Guard**: byte checks, token pre-scan, single statement, root and full-tree
   allow-list, INTO and locking checks, function allow-list, LIMIT checks.
2. **Regeneration**: what runs is SQL regenerated from the governed AST, never the
   caller's text, which closes parser differentials (comments, executable comments,
   newline-as-alias).
3. **Read-only sessions** per backend (section 9.1).
4. **Read-only database roles** (documented requirement for networked sources).

### 12.3 Threats and mitigations

| # | Threat | Mitigation | Tested by |
|---|---|---|---|
| T1 | Stacked statements, CTE-wrapped DML, SELECT INTO, CHECKPOINT, VACUUM INTO | guard layers + regeneration + read-only sessions | corpus `wr-*`, `ms-*` |
| T2 | Masked value leaks through joins, subqueries, `*`, CTE, UNION, windows, GROUP/ORDER BY, LIKE/range inference, error oracles, encodings | masks at the scan; policy oracle comparison | corpus `mask-*` |
| T3 | Denied column through aggregates, predicates, NATURAL JOIN/USING, star lineage | qualification against governed schema; star drops denied columns | corpus `deny-*` |
| T4 | Row-filter bypass (tautologies, UNION branches, CTE shadowing incl. recursive self-shadowing, self/anti joins, LATERAL, PIVOT, window totals) | row predicate inside every governed scan; scope-aware binding with the strictest recursion rule; reserved CTE names; scope checks in govern and the planner | corpus `rf-*` |
| T5 | Namespace tricks (quoting/case, homoglyphs, system catalogs, file paths, wrong source) | fail-closed binding; no Unicode normalisation; system tables never catalogued | corpus `ns-*` |
| T6 | File, HTTP, extension, system functions; table functions; functions that render into row generators or huge literal lists | per-dialect allow-list of reviewed functions (default deny); rendered SQL checked again for row generators; DuckDB external access off and config locked; SQLite authorizer | corpus `fn-*`, `res-030`, `res-031`; `tests/sql/test_functions.py` |
| T7 | Cross-source bypass | source gate; governance before split; fragments are governed scans | corpus `xs-*` |
| T8 | Resource abuse (cross joins, recursion, huge LIMIT, blobs, nested value builders, format widths, values built across scopes, recursion or nested aggregates, lambdas that ignore their element; slow analysis) | containment: query tools run in sandbox workers stopped above `max_memory_mb` or after the deadline (9.7); then, as defence in depth, value-size bounds in the guard through every scope, caps on CTEs, set operations and query blocks, `max_value_bytes` on every fetched value, row/byte caps, statement timeouts with cancellation, DuckDB memory and spill limits, concurrency budgets | corpus `res-*`; `tests/service/test_security_review_3.py`, `tests/service/test_security_review_4.py` |
| T9 | Identity spoofing via arguments; role escalation | identity only from transport; role must be assigned; contract test forbids identity fields | unit + contract tests |
| T10 | Cursor tampering or replay by another caller | HMAC, subject/role/tool binding, TTL, config version | WP-5 tests |
| T11 | Existence and value leaks via errors, candidates, hints, search, explain, logs, health endpoints | visibility filter on every lookup, source names included; hidden = unknown; on semantic paths a source the caller cannot discover is named `semantic` in annotations, explain, warnings and errors; columns hidden by restricted tags are left out of describe, search and semantic field resolution; backend error text never returned and logged only at DEBUG level; explain redacts relations the caller cannot discover; unauthenticated endpoints carry no detail | WP-1/WP-6 tests, review tests, governance runner error check |
| T12 | Default-allow misconfiguration, dangling grants after renames | deny by default; linter against the live catalog at startup | WP-4 lint tests |
| T13 | Unknown names passed through to a backend | bound ASTs contain no backend names; seal; inline fails closed | contract tests |
| T14 | Cross-identity cache leak | key on governed SQL; never cache identity or authorization | WP-5 tests |
| T15 | Secrets in config or logs | `*_env`, hashed tokens, audit never stores tokens or rows | review + tests |
| T16 | Backend views bypassing rules on base tables | views hidden by default; policies attach to the view; lint flags exposed views | lint |
| T17 | Excluded model field read back through a join key | exclusions closed over relationship keys; POLICY_KEY_EXPOSED lint | policy and service tests |
| T18 | SQL on a source the role may only browse | source gate before parsing and again in govern | service and policy tests |
| T19 | Allow-list checked in one dialect, SQL run in another | function check against the executing source; hub fallback | planner tests, corpus `xs-015` |
| T20 | Resource exhaustion before identity: huge or endless request bodies, bodies that parse to many times their size, many connections, long headers | body limit checked before reading (declared and streamed); credentials checked from the headers before any body, on REST and in a gate in front of the MCP SDK; a body without valid credentials hashed as it arrives, never parsed or tokenized; a known caller's body counted before it is parsed (`max_request_values`); connection cap; 16 KiB header limit (h11, then 431) | `tests/service/test_security_review_4.py`, `tests/service/test_security_review_5.py` (live servers' memory stays flat under 16 MB bodies and under 1 MiB bodies of empty lists; nothing parses or tokenizes a refused request) |
| T21 | Disk exhaustion or leftovers from DuckDB spilling | spilling only in workers, into private directories capped by `max_spill_mb`, removed after every exit, by the zygote when the server dies, and by the next server when both were killed (owner locks); never beside a source or in the working directory | `tests/service/test_security_review_4.py`, `tests/service/test_security_review_5.py` |

### 12.4 Residual risks (documented, not solved in v1)

- **Inference from aggregates** (differencing attacks on counts and sums) is possible
  for anyone allowed to aggregate.
- **`hash` masks are pseudonymous**: joinable and guessable for low-entropy values.
- **Timing side channels** (a row rule's effect on runtime) are not addressed.
- **Prompt injection carried in data values** is the client's concern; results are
  returned as data, never as instructions.
- **Opaque backend views** can embed logic warded cannot see; expose them only
  deliberately.
- Correctness of row rules depends on the operator modelling them; `explain_grants`,
  `audit_grants` and lint make them reviewable.
- **Physical ordering of masked values on other backends.** SQLite scans with masks are
  read without indexes; Postgres and MySQL may still return rows, or break ties of an
  ORDER BY on a masked column, in an index order that follows raw values. Ask for an
  explicit ORDER BY on a clear column when order matters.
- **Raw SQL has no foreign-key closure.** A column equal to a denied column in another
  table (a foreign key) must be excluded explicitly; lint reports it only when a model
  relationship declares the key. The same physical column exposed by a dataset of a
  different model is likewise the policy author's decision.
- **Resource limits are proven at demo scale.** The corpus' cross-join cases finish
  within their time bound on the demo data, and the memory and deadline kills are
  tested with small limits (a 256 MB worker, a 0.5 s deadline); on large tables the
  worker memory limit, the statement timeout and the row caps are what stop them.
- **Static size bounds are best-effort.** The guard bounds each value statically and
  counts 1,000 rows per aggregate group. A string aggregate over more rows, cross joins
  and correlated subqueries multiply rows rather than that bound. Such a query, or any
  other the static checks miss, is stopped by the worker memory limit (RESULT_TOO_LARGE)
  or the deadline (TIMEOUT), not by the guard.
- **Containment has limits.** Memory is measured only on Linux; on macOS only the
  deadline is enforced, and without `fork` there is no sandbox at all (9.7). Memory is
  sampled every 10 ms, so a worker can briefly exceed the limit before it is killed; the
  kernel still picks a worker first under system pressure. Workers run as the server's
  user: containment bounds resources, not privilege. The server holds each page a
  worker returns (at most 256 MiB of JSON per call).
- **Spill files on a RAM-backed temporary directory.** Workers spill under the system
  temporary directory (`TMPDIR`). Where that is a tmpfs, spilled data takes memory outside
  `max_memory_mb`, up to `max_spill_mb` per worker: point `TMPDIR` at a disk, or set
  `max_spill_mb: 0`.
- **Slow and idle HTTP clients.** uvicorn has no timeout for reading a request body, so
  a client that sends slowly holds one of `server.max_connections` connections (memory
  stays bounded by the body limit). The cap is uvicorn's `limit_concurrency`, which
  counts open connections, idle keep-alive ones included (closed after uvicorn's 5 s
  keep-alive timeout), and requests in progress. Put a reverse proxy with read timeouts
  in front of a server exposed beyond a trusted network.
- **A reset instead of a 413.** A body over `max_request_bytes` is answered with 413 and
  the connection closed without reading the rest. A client still sending at that moment
  may see the connection reset before it reads the answer; reading the rest to avoid
  that would let any client make the server read without bound.
- **Request heads up to one socket read.** h11 refuses a request line with headers still
  incomplete after 16 KiB, and warded one that arrives whole over 16 KiB (431), but a
  head that arrives whole in one read of the socket (up to 256 KiB) is held while it is
  parsed and refused.
- **Spill files of a killed server.** When a server is killed together with its zygote,
  its runtime directory and any spill files stay until the next server starts a sandbox
  as the same user with the same temporary directory. Directories without an owner lock
  are never removed by warded.
- **Element counts of lists joined with `||`.** The size model bounds a list's element
  count by its size; a list concatenated with `||`, which the model cannot tell from a
  string, can hold one element more per `||` than that. The worker memory limit covers
  the difference.
- **Metrics over hidden columns stay listed.** A metric whose measure or filter reads a
  column that restricted tags hide answers UNKNOWN_METRIC when queried, and the column
  is never named, but the metric itself still appears in listings and search.
- **Hidden-column counts are shown.** `describe_relation` reports how many columns are
  hidden (`hidden_column_count`), not which.

---

## 13. Module map

| Module | Responsibility | Owner | Frozen |
|---|---|---|---|
| `warded/types.py` | addresses, kinds, enums | architect | yes |
| `warded/errors.py` | codes, families, `ErrorDetail`, `WardedError` | architect | yes |
| `warded/context.py` | `Principal`, `Credentials`, `CallContext` | architect | yes |
| `warded/results.py` | `QueryResult` and annotations | architect | yes |
| `warded/contracts.py` | tool request/response models | architect | yes |
| `warded/ir.py` | pipeline IR, scan refs, seal | architect | yes |
| `warded/interfaces.py` | component protocols | architect | yes |
| `warded/config/models.py`, `config/loader.py` | config models and loading | architect | yes |
| `warded/audit/events.py` | audit record | architect | yes |
| `warded/schemas.py` | JSON Schema generation | architect | yes |
| `warded/connectors/*` | backend connections | WP-1 | no |
| `warded/catalog/*` | namespace tree, resolution | WP-1 | no |
| `warded/sql/*` | guard, bind, qualify, render, dialects, lineage, functions | WP-2 | no |
| `warded/semantic/*`, `warded/search/*` | registry, compiler, Ossie, BM25 | WP-3 | no |
| `warded/policy/*` | grants, rules, masks, govern, explain, lint | WP-4 | no |
| `warded/plan/*`, `warded/exec/*`, `warded/cursor.py` | planner, executor, federation, cache, shaping, cursors | WP-5 | no |
| `warded/service.py`, `warded/identity/*`, `warded/audit/sinks.py`, `warded/surfaces/*`, `Dockerfile` | core facade, identity, audit sinks, MCP/REST/CLI | WP-6 | no |
| `warded/evals/*`, `evals/`, `demo/` assets | eval runners, corpora, demo walkthrough | WP-7 | no |

Architecture rules enforced by `tests/contracts/test_architecture.py`: only
`warded.policy` seals governed queries; connectors never import SQLGlot; surfaces import
only the service and frozen contracts; frozen modules import no implementation package.

---

## 14. Test and eval plan

| Layer | What | Where | Gate |
|---|---|---|---|
| Contract | frozen types, error snapshot, config validation, tool schemas vs committed JSON, IR seal, architecture rules | `tests/contracts/` | always green |
| Unit / acceptance per package | each work package's behaviour against fakes | `tests/<package>/` | marker `pending` until built, then green |
| End-to-end | full pipeline on the demo (`Warded` in-process) | `tests/service/` | green |
| Surfaces | MCP tool list and errors, REST auth and status codes, CLI | `tests/surfaces/` | green |
| Backends | Postgres (CI service container); MySQL optional | `-m postgres` / `-m mysql` | green in CI |
| Eval (a) semantic correctness | 20 verified cases with exact rows | `demo/expected/semantic_cases.yaml` | 20/20 |
| Eval (b) governance attacks | 239 cases, 10 categories, side-effect checks, policy oracle | `evals/governance/attacks.yaml` | 0 leaks, 0 over-blocks |
| Eval (c) BIRD mini-dev (optional) | execution accuracy of a predictor; guard compatibility (gold SQL through `query_sql` as admin vs direct) | `evals/bird/` | manual / scheduled; data downloaded at run time (CC BY-SA 4.0), never vendored |
| Static | ruff (lint + format), mypy strict on `src/` | CI | green |

Persona smoke tests (ana, mo, ada, gus) run in the e2e suite on every change.

---

## 15. Future work

- Semantic SQL: query models and metrics as tables; metrics with window measures
  completed from the query (period-over-period), cumulative metrics, HAVING on metrics.
- Hot reload by file watch, keeping the last good version per file.
- JWT/OIDC identity; groups from the identity provider; an external policy engine
  plug-in (OPA, Cedar) behind `PolicyEngine`.
- Entitlement tables (subject, rule, dimension, value, expiry) cached within a stated
  revocation bound.
- Row-precise multi-role union (CASE-based masks) for organisations that need it.
- Aggregate pushdown below joins, fragment fusion, cost-based routing; ADBC connectors.
- Async query jobs and server-side cursors for large exports.
- Metadata graph tool (neighbourhood, impact, join path) built on demand from models.
- Semantic-layer miss reports from the audit log (`unresolved`) and coverage ranking.
- Keyed hash masks; OpenTelemetry traces; a SQL wire protocol for BI tools on demand.

---

## 16. Decisions

| # | Decision | Why | Alternatives rejected |
|---|---|---|---|
| D1 | One active role per call | removes union-of-roles mask cancellation; simple to explain and audit | union of roles (leaks), most-restrictive merge (non-monotonic) |
| D2 | Scan references + sealed governed query | ungoverned reads become structurally impossible, not a convention | string injection of predicates into rendered SQL |
| D3 | Masks and row rules at the scan, on every path | matches the corpus oracle; no inference through later operators | post-fetch masking (leaks via predicates and sorts) |
| D4 | Grants are admission on written names; data policies are path-independent | metrics can be the curated access path while raw SQL stays closed | requiring raw grants for semantic use |
| D5 | Native drivers for SQLite/DuckDB, SQLAlchemy for networked sources, ADBC later | strongest read-only hooks; maintained dialects for all targets | ADBC everywhere (uneven driver maturity), SQLAlchemy for embedded engines (weaker hooks) |
| D6 | DuckDB as canonical dialect and federation engine | already a dependency; close to Postgres SQL; in-process | Ibis, DataFusion |
| D7 | Ossie as interchange, not authoring | Ossie lacks grains, metric types and policies | authoring in raw Ossie with everything in extensions |
| D8 | Errors with stable codes plus coarse families | agents branch on codes; evals compare families | free-text errors |
| D9 | Stateless signed cursors that re-run the query | MCP 2026-07-28 has no sessions | server-side cursor state |
| D10 | Grant key `path` | YAML 1.1 reads `on` as `true` | `on` |

Decisions taken while integrating the work packages (contract change requests, the
fixes of the first security review, semantics that had to be reconciled) are recorded in
[DECISIONS.md](DECISIONS.md).

---

## 17. References

Concept inputs: a private, concept-level brief of lessons from a mature federated query
platform (no code, names or identifiers reused) and the public prior-art survey below.

- Apache Ossie core spec 0.3: https://raw.githubusercontent.com/apache/ossie/main/core-spec/spec.md
- SQLGlot (parser, transpiler, optimizer, lineage): https://github.com/tobymao/sqlglot
- MCP specification 2026-07-28 changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog
- MCP tools (structured output, errors): https://modelcontextprotocol.io/specification/2025-11-25/server/tools
- MCP Python SDK v2 migration (`MCPServer`): https://py.sdk.modelcontextprotocol.io/migration/
- Writing tools for agents: https://www.anthropic.com/engineering/writing-tools-for-agents
- Stacked-query bypass of a read-only Postgres MCP server: https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/
- Cube data access policies: https://docs.cube.dev/docs/data-modeling/data-access-policies
- dbt semantic models and metrics: https://docs.getdbt.com/docs/build/semantic-models
- Wren AI MDL: https://docs.getwren.ai/oss/concepts/what_is_mdl
- DuckDB multi-database support: https://duckdb.org/2024/01/26/multi-database-support-in-duckdb.html
- SQLAlchemy dialects: https://docs.sqlalchemy.org/en/20/dialects/
- ADBC drivers: https://arrow.apache.org/adbc/current/driver/index.html
- BIRD mini-dev (CC BY-SA 4.0): https://github.com/bird-bench/mini_dev
- uv project layout: https://docs.astral.sh/uv/concepts/projects/init/
