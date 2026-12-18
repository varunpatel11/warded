# Demo: an SQLite shop and a DuckDB marketing database

Two small, synthetic databases and a project that governs them. Owner: WP-7 (this
walkthrough is completed and pasted from a real run at integration).

## Files

| Path | What |
|---|---|
| `warded.yaml` | project: limits match the attack corpus (max_rows 1000, 10 s statements) |
| `sources.yaml` | `shop` (SQLite, `data/shop.sqlite`) and `marketing` (DuckDB, `data/marketing.duckdb`) |
| `models/commerce.yaml` | revenue, order_count, aov, cost_of_goods, gross_margin |
| `models/growth.yaml` | spend, clicks, impressions, ctr, attributed_revenue, roas (cross-source) |
| `policies.yaml` | roles analyst, marketing, admin, guest; principals ana, mo, ada, gus |
| `generate.py`, `verify.py`, `build_expected.py` | data generator and checks (moved in from staging) |
| `expected/semantic_cases.yaml` | 20 verified semantic cases (moved in from staging) |
| `data/` | generated databases (not committed) |

## Personas

| Subject | Role(s) | Sees |
|---|---|---|
| `ana` | analyst | all shop tables and regions; `customers.email` as `***`; no `products.unit_cost` in SQL (margin metrics still work); no marketing data |
| `mo` | marketing (region EMEA) | marketing tables filtered to EMEA campaigns and their spend and attribution; shop only through revenue metrics, also EMEA |
| `ada` | admin, analyst | everything, unmasked (or switch to `--role analyst`) |
| `gus` | guest | can browse commerce metrics, cannot query them |

Demo bearer tokens for the HTTP walkthrough: `demo-ana-token`, `demo-mo-token`,
`demo-ada-token`, `demo-gus-token` (only their SHA-256 hashes are in `warded.yaml`).

## Walkthrough (to be completed at integration)

```bash
uv run demo/generate.py
uv run warded -c demo/warded.yaml check
uv run warded -c demo/warded.yaml --as ana ls
uv run warded -c demo/warded.yaml --as ana describe customers
uv run warded -c demo/warded.yaml --as ana semantic -m revenue -m order_count -d orders.order_date --grain month
uv run warded -c demo/warded.yaml --as ana sql "SELECT email FROM customers LIMIT 3" --source shop
uv run warded -c demo/warded.yaml --as mo sql "SELECT count(*) FROM shop.orders"
uv run warded -c demo/warded.yaml --as mo grants shop.default.main.orders
uv run warded -c demo/warded.yaml --as mo explain semantic -m roas -d campaigns.channel
```
