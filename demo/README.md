# Demo: an SQLite shop and a DuckDB marketing database

Two small, fully synthetic databases and a project that governs them. All names, emails
and numbers are made up (emails use the reserved `example.com/.org/.net` domains), and
generation is deterministic (seed `20250101`). Owner: WP-7.

The walkthrough below is written so an agent can follow it step by step: every step
names the command, then what must be true of the answer. The exact output tables are
pasted in from a real run at integration (`warded` itself is assembled in that step).

## Files

| Path | What |
|---|---|
| `warded.yaml` | project: limits match the attack corpus (max_rows 1000, 10 s statements) |
| `sources.yaml` | `shop` (SQLite, `data/shop.sqlite`) and `marketing` (DuckDB, `data/marketing.duckdb`) |
| `models/commerce.yaml` | revenue, order_count, aov, cost_of_goods, gross_margin |
| `models/growth.yaml` | spend, clicks, impressions, ctr, attributed_revenue, roas (cross-source) |
| `policies.yaml` | roles analyst, marketing, admin, guest; principals ana, mo, ada, gus |
| `generate.py` | builds both databases from one seeded RNG (stdlib + `duckdb`) |
| `verify.py` | re-runs every reference SQL and asserts the expected rows exactly |
| `build_expected.py` | case definitions; runs each reference SQL and writes the YAML |
| `expected/semantic_cases.yaml` | 20 verified semantic cases with exact expected rows |
| `data/` | the generated databases: **not committed** (gitignored), built in about a second |

## Build the data

From the repository root:

```bash
uv run python demo/generate.py        # writes demo/data/shop.sqlite and demo/data/marketing.duckdb
uv run python demo/verify.py          # 20/20 cases passed; exit 1 on any drift
```

The test suite builds the data on first use (the `demo_data` fixture runs
`generate.py`), so a fresh clone needs no manual step before `uv run pytest`.

`build_expected.py` is needed only when cases or data change: it rewrites
`expected/semantic_cases.yaml`, and `verify.py` then guards against drift. The two
cross-source cases (c18, c19) attach `shop.sqlite` to DuckDB, which downloads DuckDB's
`sqlite` extension once; warded itself never needs that extension.

The databases are generated rather than committed: they are 2.6 MB of binary that
`generate.py` reproduces byte-for-byte in rows from the seed, so CI and every clone build
them instead of carrying them in history.

## Personas

| Subject | Role(s) | Sees |
|---|---|---|
| `ana` | analyst | all shop tables and regions; `customers.email` fully redacted to `***`; no `products.unit_cost` in SQL (margin metrics still work); no marketing data |
| `mo` | marketing (region EMEA) | marketing tables filtered to EMEA campaigns and their spend and attribution; shop only through revenue metrics, also EMEA |
| `ada` | admin, analyst | everything, unmasked (or switch to `--role analyst` to check what an analyst sees) |
| `gus` | guest | can browse commerce metrics, cannot query them |

Demo bearer tokens for the HTTP steps: `demo-ana-token`, `demo-mo-token`,
`demo-ada-token`, `demo-gus-token` (only their SHA-256 hashes are in `warded.yaml`).
The CLI and the MCP stdio server act as a persona with `--as`, which works only because
the demo sets `identity.allow_local: true`. Never enable that on a shared server.

## Walkthrough

Every command below runs from the repository root. Set the config once:

```bash
export WARDED_CONFIG=demo/warded.yaml   # same as passing -c demo/warded.yaml every time
uv run warded check                     # config, sources and policy lint: no errors
```

### 1. ana (analyst): discover, query a metric, see a masked column

```bash
uv run warded --as ana whoami
uv run warded --as ana ls
uv run warded --as ana ls shop.default.main
uv run warded --as ana describe customers
uv run warded --as ana search "average order value"
```

- `whoami`: subject `ana`, roles `[analyst]`, active role `analyst`.
- `ls`: sources `shop` and `semantic`; `marketing` is absent, because a role never sees
  what it cannot discover.
- `describe customers`: `email` has access `masked` (mask `redact`); the relation is not
  row-filtered for an analyst (explicit `allow_all` rule).
- `search`: the first hit is the `aov` metric.

```bash
uv run warded --as ana semantic -m revenue -m order_count -m aov -m gross_margin
uv run warded --as ana semantic -m revenue -m order_count -d orders.order_date --grain month \
    --order orders.order_date
```

- Headline KPIs (case c01): revenue `795641.11`, order_count `1677`, aov `474.44`,
  gross_margin `330569.46`. `gross_margin` works although `unit_cost` is denied in raw
  SQL: the metric is the governed access path.
- Monthly: 18 rows (2025-01 to 2026-06), column `orders.order_date__month`; the 2025 rows
  equal case c02, starting `2025-01-01 | 38207.53 | 67`.

```bash
uv run warded --as ana sql "SELECT id, email FROM customers ORDER BY id LIMIT 3" --source shop
uv run warded --as ana sql "SELECT count(*) AS n FROM customers WHERE email LIKE 'a%'" --source shop
uv run warded --as ana sql "SELECT sku, unit_cost FROM products LIMIT 3" --source shop
```

- Every `email` is `***` and the column is flagged `masked`; `annotations.masked_columns`
  lists it.
- The `LIKE 'a%'` count is `0`: the mask is applied at the scan, so predicates see `***`
  too and cannot be used to guess addresses.
- `unit_cost` fails with `COLUMN_DENIED` (family `COLUMN_DENIED`); `SELECT * FROM
  products` simply leaves the column out.

### 2. mo (marketing, EMEA): row rules everywhere, refused cross-source SQL

```bash
uv run warded --as mo sql "SELECT region, count(*) AS n FROM campaigns GROUP BY region" --source marketing
uv run warded --as mo semantic -m spend -m ctr -d campaigns.channel --order spend:desc
uv run warded --as mo semantic -m revenue -m order_count -d customers.country --order revenue:desc
```

- Only `EMEA | 8`: the row rule `region_campaigns` filters the scan, and the result says
  so (`annotations.filtered`, `row_rules_applied`).
- Spend and CTR by channel (case c14): 4 rows, EMEA campaigns only.
- Revenue by country (case c12): 7 rows, all EMEA countries. Marketing reads shop data
  only through metrics, and the EMEA rule still reaches `customers`, `orders` and
  `order_items` through the propagated `via` rules.

```bash
uv run warded --as mo sql "SELECT count(*) AS n FROM shop.orders"
uv run warded --as mo grants shop.default.main.orders
uv run warded --as mo semantic -m revenue -d customers.email
```

- The raw cross-source query is refused with `CROSS_SOURCE_DENIED`: marketing has no
  SQL grant on any `shop` relation (source gate).
- `grants` (`explain_grants`) explains why in mo's own terms: verdict `denied`, no
  covering grant for the relation, and the row rules that would apply on the metric path.
  `roles_that_allow` is not shown to mo (it needs `audit` or `explain_any`).
- A customer-level dimension is refused (case c13): `customers.email` is excluded for
  marketing, so the request fails in family `COLUMN_DENIED` and no SQL runs.

### 3. ada (admin): explain ROAS, see everything, act as an analyst

```bash
uv run warded --as ada explain semantic -m roas -d campaigns.channel
uv run warded --as ada semantic -m roas -m spend -m attributed_revenue -d campaigns.id -d campaigns.name \
    --order roas:desc --limit 5
uv run warded --as ada sql "SELECT id, email FROM customers ORDER BY id LIMIT 3" --source shop
uv run warded --as ada --role analyst sql "SELECT id, email FROM customers ORDER BY id LIMIT 3" --source shop
uv run warded --as ada grants shop.default.main.customers --principal mo
uv run warded --as ada audit-grants shop
```

- `explain semantic`: two legs (attributed revenue joins DuckDB attribution to SQLite
  order lines; spend is DuckDB only), one fragment per source plus the federation
  remainder, the policies applied to every scan and the lineage of `roas`.
- Top 5 campaigns by ROAS (case c18), joined across both sources
  (`annotations.federated: true`).
- As `admin` the emails are real; with `--role analyst` the same subject sees `***`.
  Exactly one role is active per call and nothing merges across roles.
- Explaining another principal needs `explain_any` and is audited with `on_behalf_of`;
  `audit-grants` lists who can see what under `shop`, with risk flags such as
  `wildcard_grant` and `allow_all_rows`.

### 4. gus (guest): browse but not query

```bash
uv run warded --as gus ls semantic.default.commerce
uv run warded --as gus semantic -m revenue
```

- The commerce metrics are listed with `queryable: false`.
- The query fails with `RELATION_DENIED` (verdict `discover_only` in `grants`).

### 5. Connect an MCP client

Over stdio, the identity is fixed when the server starts (one server per persona):

```json
{
  "mcpServers": {
    "warded-demo-ana": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/warded", "warded",
               "-c", "demo/warded.yaml", "--as", "ana", "serve", "mcp"]
    }
  }
}
```

The client lists nine read-only tools (`whoami`, `list_namespace`, `describe_relation`,
`search_glossary`, `query_semantic`, `query_sql`, `explain_query`, `explain_grants`,
`audit_grants`). Ask it, for example, "What was revenue by month in 2025?" and check that
it calls `query_semantic` and that the numbers match case c02.

Over HTTP, start one server and let each caller bring its own token:

```bash
uv run warded serve mcp --transport http          # MCP at http://127.0.0.1:8790/mcp
uv run warded serve rest                          # REST under http://127.0.0.1:8790/v1
curl -s -H "Authorization: Bearer demo-mo-token" http://127.0.0.1:8790/v1/whoami
```

An MCP client over HTTP sends `Authorization: Bearer demo-mo-token` on every request.
Without a token REST answers 401; `/healthz` stays open.

### 6. Run the evals

```bash
uv run pytest -m eval                                   # semantic 20/20; corpus 0 leaks, 0 over-blocks
uv run python -m warded.evals semantic   --project demo
uv run python -m warded.evals governance --project demo --report reports/governance.md
```

See [../evals/README.md](../evals/README.md) for the suites and the BIRD runner.

## Data dictionary

### Shop (`data/shop.sqlite`, SQLite)

Orders run from 2025-01-01 to 2026-06-30, with a Nov-Dec peak and mild growth.

| Table | Rows | Columns |
|---|---|---|
| `customers` | 200 | `id`, `name`, `email` (PII), `country`, `region`, `segment`, `signup_date` |
| `products` | 40 | `id`, `sku`, `name`, `category`, `unit_cost` |
| `orders` | 2,000 | `id`, `customer_id`, `order_date`, `status` |
| `order_items` | 3,767 | `order_id`, `product_id`, `quantity`, `unit_price`, `discount` |

- `region` is derived from `country`: EMEA (GB, DE, FR, ES, IT, NL, AE), AMER (US, CA,
  BR, MX), APAC (AU, NZ, JP, SG, IN). It is stored on `customers` so the marketing row
  rule (`region = 'EMEA'`) applies without a lookup table.
- `segment`: Consumer, SMB, Enterprise. `category`: Electronics, Home, Toys, Apparel, Outdoor.
- `status`: completed, shipped, cancelled, returned, pending. Only completed and shipped
  orders count toward revenue.
- `discount` is a fraction (0 to 0.20). Dates are ISO `YYYY-MM-DD` text.

### Marketing (`data/marketing.duckdb`, DuckDB)

| Table | Rows | Columns |
|---|---|---|
| `campaigns` | 24 | `id`, `name`, `channel`, `start_date`, `end_date`, `region` |
| `ad_spend_daily` | 1,267 | `campaign_id`, `date`, `impressions`, `clicks`, `spend_usd` (DECIMAL 12,2) |
| `attributed_orders` | 771 | `order_id` (= `shop.orders.id`), `campaign_id`, `touch_ts` |

- 8 campaigns per region (EMEA, AMER, APAC). Channels: search, social, display, email, video.
- Each attributed order has one touch, 0-14 days before the order, from a campaign in the
  customer's region that was live at the time. Any order status can be attributed; ROAS
  counts only completed and shipped orders.

### Metrics

| Metric | Definition |
|---|---|
| `revenue` | `SUM(quantity * unit_price * (1 - discount))` over orders with status in ('completed', 'shipped') |
| `order_count` | `COUNT(DISTINCT orders.id)` over the same orders |
| `aov` | `revenue / order_count` |
| `gross_margin` | `revenue - SUM(quantity * products.unit_cost)` over the same order lines |
| `spend` | `SUM(spend_usd)` |
| `ctr` | `SUM(clicks) / SUM(impressions)` |
| `attributed_revenue` | `revenue` of orders listed in `attributed_orders` (cross-source) |
| `roas` | `attributed_revenue / spend` per campaign or channel (cross-source) |

Conventions in the expected results: money rounded to 2 decimals, `ctr` and `roas` to 4
(`conventions.decimals` in the YAML). Time buckets are the period start date
(`YYYY-MM-DD`); weeks start on Monday.

### Governance the cases assume

| Role | Shop | Marketing | Row filter | Masking |
|---|---|---|---|---|
| `analyst` | all tables, all regions | no access | none (explicit `allow_all`) | `customers.email` fully redacted to `***` |
| `marketing` | aggregated metrics only; no customer-level fields (`customers.id`, `name`, `email`) | all tables | `customers.region = 'EMEA'` and `campaigns.region = 'EMEA'`, propagated to child tables | n/a (email not granted) |
| `admin` | everything | everything | none (explicit `allow_all`) | none |

Full redaction keeps no prefix, suffix or domain (`priya.patel40@example.org` becomes
`***`). A user filter is AND-ed with the role's row rules: a marketing query filtered to
`region = 'AMER'` returns zero rows, not an error (case c15). A request for an ungranted
source or field is refused (`access_denied`, families RELATION_DENIED or COLUMN_DENIED).

### Test cases (`expected/semantic_cases.yaml`)

Each case has `id`, `description`, a neutral `semantic_query` (`metrics`, `dimensions`,
`filters`, `time_grain`, `order_by`, `limit`, `role`), the `governance` the layer must
apply, the `dialect`, the `reference_sql` against the raw tables, and `expected`
(`columns`, `row_count`, `rows`), or `expected.error` for refusals. The top-level
`principals` block maps the neutral roles to demo principals (analyst -> `ana`,
marketing -> `mo`, admin -> `ada`).

Reference dialects: `sqlite` (on `shop.sqlite`), `duckdb` (on `marketing.duckdb`) and
`duckdb_federated` (in-memory DuckDB with both attached as `marketing` and `shop`).

Coverage: headline KPIs, day/week/month/quarter/year grains, category, region, segment
and country breakdowns, top-N with ties broken by id, redacted and clear email (c06 vs
c07), automatic EMEA row rules (c11, c12, c14, c19), an empty result from a conflicting
filter (c15), cross-source ROAS (c18, c19) and two refusals (c13, c20).

Column names in `expected.columns` come from the reference SQL; the runner
(`warded.evals.semantic`) maps them to warded's names (`orders.order_date__month`,
`revenue`) by position in `dimensions + metrics`.
