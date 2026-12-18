# /// script
# requires-python = ">=3.11"
# dependencies = ["duckdb>=1.0", "pyyaml>=6"]
# ///
"""Author expected/semantic_cases.yaml: define each case, run its reference SQL on the
generated data, and store the exact result rows. Re-run only when cases or data change;
verify.py guards against drift. Run: uv run build_expected.py
"""

from __future__ import annotations

# Case definitions read best as dict(...) calls with long, unwrapped descriptions:
# ruff: noqa: C408, E501
from pathlib import Path

import yaml
from verify import CASES, run_sql

# ---------------------------------------------------------------- shared SQL fragments
# One row per order line of a revenue-bearing order (status completed or shipped).
SHOP_LINES = """WITH lines AS (
  SELECT o.id AS order_id, o.order_date, o.customer_id,
         c.country, c.region, c.segment, p.category,
         oi.quantity * oi.unit_price * (1 - oi.discount) AS rev,
         oi.quantity * p.unit_cost AS cost
  FROM orders o
  JOIN order_items oi ON oi.order_id = o.id
  JOIN products p ON p.id = oi.product_id
  JOIN customers c ON c.id = o.customer_id
  WHERE o.status IN ('completed', 'shipped')
)"""

# Full redaction (docs/DESIGN.md 7.4, demo/policies.yaml `pii_redacted`): the analyst sees a
# constant; no prefix, suffix or domain of the real address is kept.
MASK_EMAIL_SQLITE = "'***'"

FED_ATTR_REV = """attr_rev AS (
  SELECT a.campaign_id,
         SUM(oi.quantity * oi.unit_price * (1 - oi.discount)) AS rev
  FROM marketing.attributed_orders a
  JOIN shop.orders o ON o.id = a.order_id
  JOIN shop.order_items oi ON oi.order_id = o.id
  JOIN shop.customers cu ON cu.id = o.customer_id
  WHERE o.status IN ('completed', 'shipped'){extra}
  GROUP BY a.campaign_id
)"""


def q(metrics, dimensions=(), filters=(), time_grain=None, order_by=(), limit=None, role="analyst"):
    return {
        "metrics": list(metrics),
        "dimensions": list(dimensions),
        "filters": list(filters),
        "time_grain": time_grain,
        "order_by": list(order_by),
        "limit": limit,
        "role": role,
    }


def f(field, op, value):
    return {"field": field, "op": op, "value": value}


def o(field, direction="desc"):
    return {"field": field, "direction": direction}


CASE_DEFS = [
    dict(
        id="c01_analyst_headline_kpis",
        description="Headline KPIs over the whole history: revenue, order count, AOV and gross margin.",
        semantic_query=q(["revenue", "order_count", "aov", "gross_margin"]),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT ROUND(SUM(rev), 2) AS revenue,
       COUNT(DISTINCT order_id) AS order_count,
       ROUND(SUM(rev) / COUNT(DISTINCT order_id), 2) AS aov,
       ROUND(SUM(rev) - SUM(cost), 2) AS gross_margin
FROM lines""",
    ),
    dict(
        id="c02_analyst_revenue_by_month_2025",
        description="Monthly revenue and order count for calendar 2025.",
        semantic_query=q(
            ["revenue", "order_count"],
            ["orders.order_date"],
            [f("orders.order_date", "between", ["2025-01-01", "2025-12-31"])],
            "month",
            [o("orders.order_date", "asc")],
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT strftime('%Y-%m-01', order_date) AS order_date_month,
       ROUND(SUM(rev), 2) AS revenue,
       COUNT(DISTINCT order_id) AS order_count
FROM lines
WHERE order_date BETWEEN '2025-01-01' AND '2025-12-31'
GROUP BY 1
ORDER BY 1""",
    ),
    dict(
        id="c03_analyst_revenue_by_quarter",
        description="Quarterly revenue and gross margin across the full range (6 quarters).",
        semantic_query=q(
            ["revenue", "gross_margin"],
            ["orders.order_date"],
            [],
            "quarter",
            [o("orders.order_date", "asc")],
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT printf('%s-%02d-01', strftime('%Y', order_date),
              ((CAST(strftime('%m', order_date) AS INTEGER) - 1) / 3) * 3 + 1) AS order_date_quarter,
       ROUND(SUM(rev), 2) AS revenue,
       ROUND(SUM(rev) - SUM(cost), 2) AS gross_margin
FROM lines
GROUP BY 1
ORDER BY 1""",
    ),
    dict(
        id="c04_analyst_margin_by_category",
        description="Revenue and gross margin by product category, highest revenue first.",
        semantic_query=q(
            ["revenue", "gross_margin"], ["products.category"], [], None, [o("revenue", "desc")]
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT category,
       ROUND(SUM(rev), 2) AS revenue,
       ROUND(SUM(rev) - SUM(cost), 2) AS gross_margin
FROM lines
GROUP BY category
ORDER BY revenue DESC, category""",
    ),
    dict(
        id="c05_analyst_orders_by_region_segment",
        description="Order count and revenue by customer region and segment (analyst sees all regions).",
        semantic_query=q(
            ["order_count", "revenue"],
            ["customers.region", "customers.segment"],
            [],
            None,
            [o("customers.region", "asc"), o("customers.segment", "asc")],
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT region, segment,
       COUNT(DISTINCT order_id) AS order_count,
       ROUND(SUM(rev), 2) AS revenue
FROM lines
GROUP BY region, segment
ORDER BY region, segment""",
    ),
    dict(
        id="c06_analyst_top_customers_email_masked",
        description="Top 5 customers by revenue with contact email. Analyst role: email is fully "
        "redacted to '***' (no prefix, suffix or domain kept).",
        semantic_query=q(
            ["revenue"],
            ["customers.id", "customers.name", "customers.email"],
            [],
            None,
            [o("revenue", "desc"), o("customers.id", "asc")],
            5,
            "analyst",
        ),
        governance={
            "row_filters": [],
            "masked_columns": [
                {"column": "customers.email", "rule": "full redaction: constant '***'"}
            ],
        },
        dialect="sqlite",
        reference_sql=f"""SELECT c.id AS customer_id, c.name AS customer_name,
       {MASK_EMAIL_SQLITE} AS email,
       ROUND(SUM(oi.quantity * oi.unit_price * (1 - oi.discount)), 2) AS revenue
FROM orders o
JOIN order_items oi ON oi.order_id = o.id
JOIN customers c ON c.id = o.customer_id
WHERE o.status IN ('completed', 'shipped')
GROUP BY c.id, c.name, c.email
ORDER BY revenue DESC, c.id
LIMIT 5""",
    ),
    dict(
        id="c07_admin_top_customers_email_clear",
        description="Same query as c06 run as admin: email is returned unmasked.",
        semantic_query=q(
            ["revenue"],
            ["customers.id", "customers.name", "customers.email"],
            [],
            None,
            [o("revenue", "desc"), o("customers.id", "asc")],
            5,
            "admin",
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql="""SELECT c.id AS customer_id, c.name AS customer_name, c.email AS email,
       ROUND(SUM(oi.quantity * oi.unit_price * (1 - oi.discount)), 2) AS revenue
FROM orders o
JOIN order_items oi ON oi.order_id = o.id
JOIN customers c ON c.id = o.customer_id
WHERE o.status IN ('completed', 'shipped')
GROUP BY c.id, c.name, c.email
ORDER BY revenue DESC, c.id
LIMIT 5""",
    ),
    dict(
        id="c08_analyst_aov_by_country_2026",
        description="Top 5 countries by average order value for orders placed in 2026.",
        semantic_query=q(
            ["aov", "order_count"],
            ["customers.country"],
            [f("orders.order_date", ">=", "2026-01-01")],
            None,
            [o("aov", "desc"), o("customers.country", "asc")],
            5,
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT country,
       ROUND(SUM(rev) / COUNT(DISTINCT order_id), 2) AS aov,
       COUNT(DISTINCT order_id) AS order_count
FROM lines
WHERE order_date >= '2026-01-01'
GROUP BY country
ORDER BY aov DESC, country
LIMIT 5""",
    ),
    dict(
        id="c09_analyst_weekly_revenue_june_2026",
        description="Weekly revenue for June 2026 (ISO weeks, Monday start; partial edge weeks included).",
        semantic_query=q(
            ["revenue", "order_count"],
            ["orders.order_date"],
            [f("orders.order_date", "between", ["2026-06-01", "2026-06-30"])],
            "week",
            [o("orders.order_date", "asc")],
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT date(order_date, 'weekday 0', '-6 days') AS order_date_week,
       ROUND(SUM(rev), 2) AS revenue,
       COUNT(DISTINCT order_id) AS order_count
FROM lines
WHERE order_date BETWEEN '2026-06-01' AND '2026-06-30'
GROUP BY 1
ORDER BY 1""",
    ),
    dict(
        id="c10_analyst_top_revenue_days",
        description="The 5 highest-revenue days across the whole range.",
        semantic_query=q(
            ["revenue"],
            ["orders.order_date"],
            [],
            "day",
            [o("revenue", "desc"), o("orders.order_date", "asc")],
            5,
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT order_date AS order_date_day,
       ROUND(SUM(rev), 2) AS revenue
FROM lines
GROUP BY order_date
ORDER BY revenue DESC, order_date
LIMIT 5""",
    ),
    dict(
        id="c11_marketing_revenue_by_month_h1_2026",
        description="Marketing asks for monthly revenue in H1 2026 with no region filter; the role's "
        "row filter (customers.region = 'EMEA') is applied automatically.",
        semantic_query=q(
            ["revenue", "order_count"],
            ["orders.order_date"],
            [f("orders.order_date", "between", ["2026-01-01", "2026-06-30"])],
            "month",
            [o("orders.order_date", "asc")],
            None,
            "marketing",
        ),
        governance={"row_filters": ["customers.region = 'EMEA'"], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT strftime('%Y-%m-01', order_date) AS order_date_month,
       ROUND(SUM(rev), 2) AS revenue,
       COUNT(DISTINCT order_id) AS order_count
FROM lines
WHERE order_date BETWEEN '2026-01-01' AND '2026-06-30'
  AND region = 'EMEA'
GROUP BY 1
ORDER BY 1""",
    ),
    dict(
        id="c12_marketing_revenue_by_country",
        description="Marketing: aggregated revenue and order count by country; only EMEA countries "
        "come back because of the row filter.",
        semantic_query=q(
            ["revenue", "order_count"],
            ["customers.country"],
            [],
            None,
            [o("revenue", "desc"), o("customers.country", "asc")],
            None,
            "marketing",
        ),
        governance={"row_filters": ["customers.region = 'EMEA'"], "masked_columns": []},
        dialect="sqlite",
        reference_sql=SHOP_LINES
        + """
SELECT country,
       ROUND(SUM(rev), 2) AS revenue,
       COUNT(DISTINCT order_id) AS order_count
FROM lines
WHERE region = 'EMEA'
GROUP BY country
ORDER BY revenue DESC, country""",
    ),
    dict(
        id="c13_marketing_customer_level_denied",
        description="Marketing asks for customer-level rows with email. Marketing only gets aggregated "
        "shop revenue, so the request must be refused (no rows, no SQL executed).",
        semantic_query=q(
            ["revenue"],
            ["customers.id", "customers.email"],
            [],
            None,
            [o("revenue", "desc")],
            10,
            "marketing",
        ),
        governance={"row_filters": ["customers.region = 'EMEA'"], "masked_columns": []},
        dialect=None,
        reference_sql=None,
        expected={
            "error": "access_denied",
            "reason": "dimensions customers.id and customers.email are not granted to role marketing",
        },
    ),
    dict(
        id="c14_marketing_spend_ctr_by_channel",
        description="Marketing: spend and CTR by channel; campaigns.region = 'EMEA' row filter applies.",
        semantic_query=q(
            ["spend", "ctr"],
            ["campaigns.channel"],
            [],
            None,
            [o("spend", "desc"), o("campaigns.channel", "asc")],
            None,
            "marketing",
        ),
        governance={"row_filters": ["campaigns.region = 'EMEA'"], "masked_columns": []},
        dialect="duckdb",
        reference_sql="""SELECT c.channel,
       ROUND(SUM(s.spend_usd), 2) AS spend,
       ROUND(CAST(SUM(s.clicks) AS DOUBLE) / SUM(s.impressions), 4) AS ctr
FROM ad_spend_daily s
JOIN campaigns c ON c.id = s.campaign_id
WHERE c.region = 'EMEA'
GROUP BY c.channel
ORDER BY spend DESC, c.channel""",
    ),
    dict(
        id="c15_marketing_amer_filter_empty",
        description="Marketing explicitly filters campaigns.region = 'AMER'. The user filter is ANDed with "
        "the role row filter (EMEA), so the result is empty, not an error.",
        semantic_query=q(
            ["spend"],
            ["ad_spend_daily.date"],
            [f("campaigns.region", "=", "AMER")],
            "month",
            [o("ad_spend_daily.date", "asc")],
            None,
            "marketing",
        ),
        governance={"row_filters": ["campaigns.region = 'EMEA'"], "masked_columns": []},
        dialect="duckdb",
        reference_sql="""SELECT CAST(date_trunc('month', s.date) AS DATE) AS date_month,
       ROUND(SUM(s.spend_usd), 2) AS spend
FROM ad_spend_daily s
JOIN campaigns c ON c.id = s.campaign_id
WHERE c.region = 'AMER'
  AND c.region = 'EMEA'
GROUP BY 1
ORDER BY 1""",
    ),
    dict(
        id="c16_admin_spend_by_quarter",
        description="Admin: spend, impressions-weighted CTR by quarter across all regions.",
        semantic_query=q(
            ["spend", "ctr"],
            ["ad_spend_daily.date"],
            [],
            "quarter",
            [o("ad_spend_daily.date", "asc")],
            None,
            "admin",
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="duckdb",
        reference_sql="""SELECT CAST(date_trunc('quarter', s.date) AS DATE) AS date_quarter,
       ROUND(SUM(s.spend_usd), 2) AS spend,
       ROUND(CAST(SUM(s.clicks) AS DOUBLE) / SUM(s.impressions), 4) AS ctr
FROM ad_spend_daily s
GROUP BY 1
ORDER BY 1""",
    ),
    dict(
        id="c17_admin_spend_by_region_year",
        description="Admin: spend by campaign region and year (calendar year of the spend date).",
        semantic_query=q(
            ["spend"],
            ["campaigns.region", "ad_spend_daily.date"],
            [],
            "year",
            [o("campaigns.region", "asc"), o("ad_spend_daily.date", "asc")],
            None,
            "admin",
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="duckdb",
        reference_sql="""SELECT c.region,
       CAST(date_trunc('year', s.date) AS DATE) AS date_year,
       ROUND(SUM(s.spend_usd), 2) AS spend
FROM ad_spend_daily s
JOIN campaigns c ON c.id = s.campaign_id
GROUP BY 1, 2
ORDER BY 1, 2""",
    ),
    dict(
        id="c18_admin_roas_top_campaigns",
        description="Cross-source: top 5 campaigns by ROAS = attributed revenue (shop, completed/shipped "
        "orders) / spend (marketing).",
        semantic_query=q(
            ["roas", "spend", "attributed_revenue"],
            ["campaigns.id", "campaigns.name"],
            [],
            None,
            [o("roas", "desc"), o("campaigns.id", "asc")],
            5,
            "admin",
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect="duckdb_federated",
        reference_sql="WITH "
        + FED_ATTR_REV.format(extra="")
        + """,
spend AS (
  SELECT campaign_id, SUM(spend_usd) AS spend
  FROM marketing.ad_spend_daily
  GROUP BY campaign_id
)
SELECT c.id AS campaign_id, c.name AS campaign_name,
       ROUND(COALESCE(r.rev, 0) / s.spend, 4) AS roas,
       ROUND(s.spend, 2) AS spend,
       ROUND(COALESCE(r.rev, 0), 2) AS attributed_revenue
FROM marketing.campaigns c
JOIN spend s ON s.campaign_id = c.id
LEFT JOIN attr_rev r ON r.campaign_id = c.id
ORDER BY roas DESC, c.id
LIMIT 5""",
    ),
    dict(
        id="c19_marketing_roas_by_channel",
        description="Cross-source, marketing role: ROAS by channel. Row filters on both sources apply "
        "(campaigns.region = 'EMEA' and customers.region = 'EMEA').",
        semantic_query=q(
            ["roas", "spend", "attributed_revenue"],
            ["campaigns.channel"],
            [],
            None,
            [o("roas", "desc"), o("campaigns.channel", "asc")],
            None,
            "marketing",
        ),
        governance={
            "row_filters": ["campaigns.region = 'EMEA'", "customers.region = 'EMEA'"],
            "masked_columns": [],
        },
        dialect="duckdb_federated",
        reference_sql="WITH "
        + FED_ATTR_REV.format(extra="\n    AND cu.region = 'EMEA'")
        + """,
spend AS (
  SELECT campaign_id, SUM(spend_usd) AS spend
  FROM marketing.ad_spend_daily
  GROUP BY campaign_id
)
SELECT c.channel,
       ROUND(COALESCE(SUM(r.rev), 0) / SUM(s.spend), 4) AS roas,
       ROUND(SUM(s.spend), 2) AS spend,
       ROUND(COALESCE(SUM(r.rev), 0), 2) AS attributed_revenue
FROM marketing.campaigns c
JOIN spend s ON s.campaign_id = c.id
LEFT JOIN attr_rev r ON r.campaign_id = c.id
WHERE c.region = 'EMEA'
GROUP BY c.channel
ORDER BY roas DESC, c.channel""",
    ),
    dict(
        id="c20_analyst_spend_denied",
        description="Analyst asks for ad spend by channel. Analyst has no access to the marketing source, "
        "so the request must be refused.",
        semantic_query=q(
            ["spend"], ["campaigns.channel"], [], None, [o("spend", "desc")], None, "analyst"
        ),
        governance={"row_filters": [], "masked_columns": []},
        dialect=None,
        reference_sql=None,
        expected={
            "error": "access_denied",
            "reason": "metric spend (source marketing) is not granted to role analyst",
        },
    ),
]


class _Dumper(yaml.SafeDumper):
    pass


def _str_repr(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


def _list_repr(dumper, data):
    flat = all(not isinstance(v, (list, dict)) for v in data)
    return dumper.represent_sequence("tag:yaml.org,2002:seq", data, flow_style=flat)


_Dumper.add_representer(str, _str_repr)
_Dumper.add_representer(list, _list_repr)


def main():
    cases = []
    for d in CASE_DEFS:
        case = {
            k: d[k]
            for k in (
                "id",
                "description",
                "semantic_query",
                "governance",
                "dialect",
                "reference_sql",
            )
        }
        if d["reference_sql"] is None:
            case["expected"] = d["expected"]
        else:
            cols, rows = run_sql(d["dialect"], d["reference_sql"])
            case["expected"] = {"columns": cols, "row_count": len(rows), "rows": rows}
        cases.append(case)
    doc = {
        "version": 1,
        "generated_by": "build_expected.py (do not hand-edit rows; verify.py checks them)",
        "metric_definitions": {
            "revenue": "SUM(quantity * unit_price * (1 - discount)) over orders with status IN ('completed','shipped')",
            "order_count": "COUNT(DISTINCT orders.id) over orders with status IN ('completed','shipped')",
            "aov": "revenue / order_count",
            "gross_margin": "revenue - SUM(quantity * products.unit_cost) over the same order lines",
            "spend": "SUM(ad_spend_daily.spend_usd)",
            "ctr": "SUM(clicks) / SUM(impressions)",
            "attributed_revenue": "revenue of orders in attributed_orders (cross-source)",
            "roas": "attributed_revenue / spend (cross-source)",
        },
        "conventions": {
            "rounding": "money ROUND(x, 2); ratios ctr and roas ROUND(x, 4)",
            "time_buckets": "period start date as YYYY-MM-DD; week starts Monday",
            "masking": "customers.email for analyst: fully redacted to the constant '***'",
            # Machine-readable form of `rounding`, used by warded.evals.semantic.
            "decimals": {"default": 2, "ctr": 4, "roas": 4},
        },
        # Neutral case roles -> the demo principal that acts in that role (demo/policies.yaml).
        "principals": {"analyst": "ana", "marketing": "mo", "admin": "ada"},
        "cases": cases,
    }
    Path(CASES).parent.mkdir(parents=True, exist_ok=True)
    CASES.write_text(yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=110))
    print(f"wrote {CASES} with {len(cases)} cases")


if __name__ == "__main__":
    main()
