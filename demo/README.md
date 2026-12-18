# Demo: an SQLite shop and a DuckDB marketing database

Two small, fully synthetic databases and a project that governs them. All names, emails
and numbers are made up (emails use the reserved `example.com/.org/.net` domains), and
generation is deterministic (seed `20250101`).

The walkthrough below is written so an agent can follow it step by step: every step
names the command, shows the real output, then says what must be true of the answer.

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

Every command below runs from the repository root, and every output is pasted from a
real run of 0.1.0. Set the config once:

```bash
export WARDED_CONFIG=demo/warded.yaml   # same as passing -c demo/warded.yaml every time
uv run warded check                     # config, sources and policy lint
```

```text
source marketing: ok
source shop: ok
check ok (sha256:3e455fef2bd0eb812aa4648e17ae95b5)
```

### 1. ana (analyst): discover, query a metric, see a masked column

```bash
uv run warded --as ana ls
uv run warded --as ana describe customers
uv run warded --as ana describe shop.default.main.customers
```

```text
name      type    kind  queryable  description
--------  ------  ----  ---------  ------------------------------------------------------------
semantic  source        true       Curated models and metrics.
shop      source        true       Online shop (SQLite). Customers, products, orders and order

error AMBIGUOUS_NAME (RELATION_DENIED): Name 'customers' matches 2 relations.
hint: Qualify the name with one of the candidates.
candidates: semantic.default.commerce.customers, shop.default.main.customers

shop.default.main.customers (table, queryable: true)
column       type     access  mask    description
-----------  -------  ------  ------  -----------
id           Integer  clear
name         String   clear
email        String   masked  redact
country      String   clear
region       String   clear
segment      String   clear
signup_date  String   clear
```

- `ls`: sources `shop` and `semantic`; `marketing` is absent, because a role never sees
  what it cannot discover.
- `customers` names both the shop table and the commerce dataset, and ana can see both,
  so the short name is ambiguous and the error lists the candidates.
- `email` has access `masked` (mask `redact`). `uv run warded --as ana search "average
  order value"` ranks the `aov` metric first.

```bash
uv run warded --as ana semantic -m revenue -m order_count -m aov -m gross_margin
uv run warded --as ana semantic -m revenue -m order_count -d orders.order_date --grain month \
    --order orders.order_date
```

```text
revenue      order_count  aov                gross_margin
-----------  -----------  -----------------  ------------
795641.1145  1677         474.4431213476446  330569.4645
(1 row(s))

orders.order_date__month  revenue             order_count
------------------------  ------------------  -----------
2025-01-01                38207.5325          67
2025-02-01                28270.0005          54
2025-03-01                33923.0435          77
...                                           (18 rows, 2025-01 to 2026-06)
```

- Headline KPIs match case c01. `gross_margin` works although `unit_cost` is denied in
  raw SQL: the metric is the governed access path.

```bash
uv run warded --as ana sql "SELECT id, email FROM customers ORDER BY id LIMIT 3" --source shop
uv run warded --as ana sql "SELECT count(*) AS n FROM customers WHERE email LIKE 'a%'" --source shop
uv run warded --as ana sql "SELECT sku, unit_cost FROM products LIMIT 3" --source shop
uv run warded --as ana sql "SELECT * FROM products ORDER BY id LIMIT 2" --source shop
```

```text
id  email
--  -----
1   ***
2   ***
3   ***
(3 row(s); masked: email)

n
-
0
(1 row(s))

error COLUMN_DENIED (COLUMN_DENIED): Your role 'analyst' may not read 'unit_cost' of shop.default.main.products.
hint: Remove the column named in details.column, or call explain_grants on the relation.

id  sku       name             category
--  --------  ---------------  -----------
1   ELE-0001  Max Headphones   Electronics
2   ELE-0002  Classic Speaker  Electronics
(2 row(s))
```

- The mask is applied at the scan, so predicates see `***` too: `LIKE 'a%'` counts 0
  and cannot be used to guess addresses.
- Naming `unit_cost` fails; `SELECT *` simply leaves it out.

### 2. mo (marketing, EMEA): row rules everywhere, aggregates only

```bash
uv run warded --as mo sql "SELECT region, count(*) AS n FROM campaigns GROUP BY region" --source marketing
uv run warded --as mo semantic -m spend -m ctr -d campaigns.channel --order spend:desc
uv run warded --as mo semantic -m revenue -m order_count -d customers.country --order revenue:desc
```

```text
region  n
------  -
EMEA    8
(1 row(s); filtered by region_campaigns)

campaigns.channel  spend     ctr
-----------------  --------  --------------------
search             72240.71  0.049672959703937945
video              22329.2   0.009087548579820767
display            5695.69   0.004825854515567151
email              1573.22   0.019687857291790716
(4 row(s); filtered by region_ad_spend, region_campaigns)

customers.country  revenue     order_count
-----------------  ----------  -----------
DE                 93436.7     220
GB                 84887.28    135
FR                 60966.2385  122
IT                 48876.948   97
AE                 19907.8285  25
ES                 17541.04    39
NL                 10516.3815  26
(7 row(s); filtered by region_order_items, region_orders, region_customers)
```

- Only EMEA rows, and every result says which rules filtered it. Marketing reads shop
  data only through metrics, and the EMEA rule still reaches `customers`, `orders` and
  `order_items` through the propagated `via` rules (cases c12, c14).

```bash
uv run warded --as mo sql "SELECT count(*) AS n FROM shop.orders"
uv run warded --as mo semantic -m revenue -d customers.email
uv run warded --as mo semantic -m revenue -d orders.customer_id
uv run warded --as mo grants shop.default.main.orders
```

```text
error UNKNOWN_RELATION (RELATION_DENIED): No relation named 'shop.orders' is visible to you.
hint: Check candidates, or call list_namespace or search_glossary to find the name.

error COLUMN_DENIED (COLUMN_DENIED): Your role 'marketing' may not read 'email' of semantic.default.commerce.customers.

error COLUMN_DENIED (COLUMN_DENIED): Your role 'marketing' may not read 'customer_id' of semantic.default.commerce.orders.

subject: mo
role: marketing
object: shop.default.main.orders
verdict: denied
summary: Role 'marketing' has no grant that lets it see 'shop.default.main.orders'.
```

- Raw SQL on `shop` fails as if `shop` did not exist: marketing cannot discover any
  shop relation, so `shop.orders` gets the same answer as a made-up `zzz.orders`.
- Customer-level fields are refused (case c13), and so is `orders.customer_id`: it joins
  to the excluded `customers.id`, so it carries the same values and is excluded with it.
- `grants` (`explain_grants`) answers in mo's own terms. `roles_that_allow` stays empty
  for mo: listing other roles needs `audit` or `explain_any`.
- `uv run warded --as mo explain semantic -m revenue -d customers.country` shows the
  plan with the shop fragment's SQL redacted, the scans named by their datasets and the
  source itself named `semantic`, because mo cannot discover shop.

### 3. ada (admin): explain ROAS, see everything, act as an analyst

```bash
uv run warded --as ada explain semantic -m roas -d campaigns.channel
uv run warded --as ada semantic -m roas -m spend -m attributed_revenue -d campaigns.id -d campaigns.name \
    --order roas:desc --limit 5
```

```text
campaigns.id  campaigns.name                          roas                spend    attributed_revenue
------------  --------------------------------------  ------------------  -------  ------------------
17            APAC New Year Sale 2025 (email)         23.194087405946387  547.56   12700.154500000002
3             EMEA Summer Outdoors 2025 (email)       15.090243487627205  1058.37  15971.061000000003
11            AMER Summer Outdoors 2025 (display)     11.553107515342218  959.77   11088.326
8             EMEA Loyalty Reactivation 2026 (email)  9.66911721860736    514.85   4978.1449999999995
14            AMER Holiday Gifting 2025 (display)     9.292810153623824   1591.55  14789.971999999998
(5 row(s); federated across marketing, shop)
warning: Fragment f2 reads every governed row of shop.default.main.order_items from shop (no filter could be pushed down).
...
```

- `explain`: two legs (attributed revenue joins DuckDB attribution to SQLite order
  lines; spend is DuckDB only), one fragment per source and scan, the federation
  remainder, the policies on every scan and the lineage of `roas`.
- Case c18: the top campaigns joined across both sources, with the fragments that could
  not be filtered at the source called out.

```bash
uv run warded --as ada sql "SELECT id, email FROM customers ORDER BY id LIMIT 3" --source shop
uv run warded --as ada --role analyst sql "SELECT id, email FROM customers ORDER BY id LIMIT 3" --source shop
uv run warded --as ada grants shop.default.main.customers --principal mo
uv run warded --as ada audit-grants shop
```

```text
id  email
--  ------------------------
1   hugo.garcia1@example.org
2   mia.schmidt2@example.net
3   ravi.haddad3@example.net
(3 row(s))

id  email
--  -----
1   ***
2   ***
3   ***
(3 row(s); masked: email)
```

- One subject, two roles: exactly one is active per call and nothing merges across them.
- Explaining another principal needs `explain_any` and is audited with `on_behalf_of`
  (here: verdict `denied`, `roles_that_allow: [admin, analyst]`). `audit-grants` lists
  who can see what under `shop`, with risk flags such as `allow_all_rows`.

### 4. gus (guest): browse but not query

```bash
uv run warded --as gus ls semantic.default.commerce
uv run warded --as gus semantic -m revenue
```

```text
name           type      kind    queryable  description
-------------  --------  ------  ---------  ------------------------------------------------------------
aov            relation  metric  false      Average order value.
...
revenue        relation  metric  false      Net revenue of completed and shipped orders.

error RELATION_DENIED (RELATION_DENIED): Your role 'guest' can see semantic.default.commerce.revenue but not query it.
hint: Call explain_grants on the object to see why.
```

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
`audit_grants`). A smoke run with the MCP Python SDK's stdio client, one server per
persona:

```text
ana: 9 tools; query_sql -> rows=[['***'], ['***']]
mo: 9 tools; query_semantic -> rows=[['AE', 19907.8285], ['DE', 93436.7], ['ES', 17541.04]]
ada: 9 tools; query_sql -> rows=[[771]]
gus: 9 tools; query_semantic -> error: RELATION_DENIED: Your role 'guest' can see semantic.default.commerce.revenue but not query it.
```

Over HTTP, start one server and let each caller bring its own token:

```bash
uv run warded serve mcp --transport http          # MCP at http://127.0.0.1:8790/mcp
uv run warded serve rest                          # REST under http://127.0.0.1:8790/v1
curl -s -H "Authorization: Bearer demo-mo-token" http://127.0.0.1:8790/v1/whoami
```

An MCP client over HTTP sends `Authorization: Bearer demo-mo-token` on every request.
Without a valid token both servers answer 401 (and audit the refusal) before they parse
anything of the request; `/healthz` (and REST's `/readyz`) stay open and answer only
`{"status": "ok"}`.

### 6. Run the evals

```bash
uv run pytest -m eval                                   # both suites through the service
uv run warded eval semantic                             # 20/20
uv run warded eval governance                           # 239 cases: 0 leaks, 0 over-blocks
```

See [../evals/README.md](../evals/README.md) for the suites, the measured results and
the BIRD runner.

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
| `marketing` | aggregated metrics only; no customer-level fields (`customers.id`, `name`, `email`, and the key `orders.customer_id`) | all tables | `customers.region = 'EMEA'` and `campaigns.region = 'EMEA'`, propagated to child tables | n/a (email not granted) |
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
