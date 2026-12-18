# /// script
# requires-python = ">=3.11"
# dependencies = ["duckdb>=1.0"]
# ///
"""Generate the synthetic demo databases.

Writes:
  data/shop.sqlite        - SQLite: customers, products, orders, order_items
  data/marketing.duckdb   - DuckDB: campaigns, ad_spend_daily, attributed_orders

Fully deterministic: one seeded RNG, fixed generation order, files rebuilt from scratch.
Stdlib + duckdb only. Run: uv run generate.py
"""

from __future__ import annotations

import datetime as dt
import random
import sqlite3
from pathlib import Path

import duckdb

SEED = 20250101
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
SHOP_PATH = DATA / "shop.sqlite"
MKT_PATH = DATA / "marketing.duckdb"

START = dt.date(2025, 1, 1)
END = dt.date(2026, 6, 30)

N_CUSTOMERS = 200
N_ORDERS = 2000

# country -> (region, weight)
COUNTRIES = {
    "GB": ("EMEA", 9),
    "DE": ("EMEA", 8),
    "FR": ("EMEA", 6),
    "ES": ("EMEA", 4),
    "IT": ("EMEA", 4),
    "NL": ("EMEA", 3),
    "AE": ("EMEA", 2),
    "US": ("AMER", 18),
    "CA": ("AMER", 6),
    "BR": ("AMER", 4),
    "MX": ("AMER", 3),
    "AU": ("APAC", 6),
    "NZ": ("APAC", 2),
    "JP": ("APAC", 5),
    "SG": ("APAC", 2),
    "IN": ("APAC", 4),
}
SEGMENTS = [("Consumer", 60), ("SMB", 28), ("Enterprise", 12)]
FIRST = [
    "Ava",
    "Liam",
    "Mia",
    "Noah",
    "Zoe",
    "Ethan",
    "Isla",
    "Lucas",
    "Ruby",
    "Leo",
    "Aria",
    "Omar",
    "Hana",
    "Kenji",
    "Priya",
    "Arjun",
    "Sofia",
    "Mateo",
    "Elena",
    "Jonas",
    "Lena",
    "Felix",
    "Chloe",
    "Hugo",
    "Nora",
    "Amir",
    "Yuki",
    "Mei",
    "Diego",
    "Clara",
    "Theo",
    "Ines",
    "Ravi",
    "Freya",
    "Tariq",
]
LAST = [
    "Smith",
    "Muller",
    "Martin",
    "Garcia",
    "Rossi",
    "de Vries",
    "Haddad",
    "Johnson",
    "Tremblay",
    "Silva",
    "Hernandez",
    "Brown",
    "Walker",
    "Tanaka",
    "Tan",
    "Sharma",
    "Patel",
    "Schmidt",
    "Dubois",
    "Lopez",
    "Bianchi",
    "Jansen",
    "Nakamura",
    "Wilson",
    "Chen",
    "Kim",
    "Nguyen",
    "Okafor",
    "Novak",
]
EMAIL_DOMAINS = ["example.com", "example.org", "example.net"]

CATEGORIES = {
    # category: (sku prefix, cost range, markup range, product nouns)
    "Electronics": (
        "ELE",
        (40, 260),
        (1.35, 1.7),
        [
            "Headphones",
            "Speaker",
            "Charger",
            "Webcam",
            "Keyboard",
            "Monitor Arm",
            "Smart Plug",
            "Earbuds",
        ],
    ),
    "Home": (
        "HOM",
        (8, 90),
        (1.6, 2.3),
        [
            "Lamp",
            "Kettle",
            "Throw Blanket",
            "Cookware Set",
            "Vase",
            "Storage Box",
            "Rug",
            "Candle Set",
        ],
    ),
    "Toys": (
        "TOY",
        (5, 45),
        (1.8, 2.6),
        [
            "Building Kit",
            "Plush Bear",
            "Puzzle",
            "RC Car",
            "Water Blaster",
            "Doll House",
            "Card Game",
            "Robot Kit",
        ],
    ),
    "Apparel": (
        "APP",
        (6, 60),
        (2.0, 3.0),
        [
            "Hoodie",
            "Rain Jacket",
            "Sneakers",
            "Cap",
            "Socks 3-Pack",
            "Backpack",
            "T-Shirt",
            "Gloves",
        ],
    ),
    "Outdoor": (
        "OUT",
        (15, 180),
        (1.5, 2.0),
        [
            "Tent",
            "Camp Chair",
            "Cooler",
            "Hiking Poles",
            "Headlamp",
            "Sleeping Bag",
            "Water Bottle",
            "Hammock",
        ],
    ),
}
ADJ = ["Classic", "Pro", "Lite", "Max", "Eco", "Mini", "Plus", "Studio"]

STATUSES = [("completed", 72), ("shipped", 12), ("cancelled", 8), ("returned", 5), ("pending", 3)]
DISCOUNTS = [0.0, 0.0, 0.0, 0.0, 0.05, 0.05, 0.10, 0.15, 0.20]
# month seasonality weight
SEASON = {
    1: 0.8,
    2: 0.8,
    3: 0.9,
    4: 0.9,
    5: 1.0,
    6: 1.0,
    7: 0.9,
    8: 0.9,
    9: 1.0,
    10: 1.1,
    11: 1.6,
    12: 1.9,
}

CHANNELS = ["search", "social", "display", "email", "video"]
# channel: (cpm range USD, ctr range)
CHANNEL_ECON = {
    "search": ((18.0, 30.0), (0.030, 0.060)),
    "social": ((6.0, 12.0), (0.008, 0.016)),
    "display": ((2.0, 5.0), (0.002, 0.006)),
    "email": ((0.5, 1.5), (0.015, 0.035)),
    "video": ((9.0, 18.0), (0.004, 0.010)),
}
CAMPAIGN_THEMES = [
    "New Year Sale",
    "Spring Launch",
    "Summer Outdoors",
    "Back to School",
    "Black Friday",
    "Holiday Gifting",
    "Brand Awareness",
    "Loyalty Reactivation",
]


def weighted(rng: random.Random, pairs):
    items, weights = zip(*pairs, strict=True)
    return rng.choices(items, weights=weights, k=1)[0]


def rand_date(rng: random.Random, lo: dt.date, hi: dt.date) -> dt.date:
    return lo + dt.timedelta(days=rng.randint(0, (hi - lo).days))


def build_customers(rng):
    rows = []
    country_pairs = [(c, w) for c, (_, w) in COUNTRIES.items()]
    for cid in range(1, N_CUSTOMERS + 1):
        first, last = rng.choice(FIRST), rng.choice(LAST)
        country = weighted(rng, country_pairs)
        region = COUNTRIES[country][0]
        segment = weighted(rng, SEGMENTS)
        signup = rand_date(rng, dt.date(2023, 1, 1), dt.date(2026, 3, 31))
        local = f"{first}.{last}".lower().replace(" ", "")
        email = f"{local}{cid}@{rng.choice(EMAIL_DOMAINS)}"
        if segment != "Consumer":
            name = f"{last} {rng.choice(['Trading', 'Group', 'Retail', 'Labs', 'Partners'])}"
        else:
            name = f"{first} {last}"
        rows.append((cid, name, email, country, region, segment, signup.isoformat()))
    return rows


def build_products(rng):
    rows = []
    pid = 0
    price = {}
    for cat, (prefix, (clo, chi), (mlo, mhi), nouns) in CATEGORIES.items():
        for i, noun in enumerate(nouns, start=1):
            pid += 1
            cost = round(rng.uniform(clo, chi), 2)
            list_price = round(cost * rng.uniform(mlo, mhi), 2)
            name = f"{rng.choice(ADJ)} {noun}"
            rows.append((pid, f"{prefix}-{i:04d}", name, cat, cost))
            price[pid] = list_price
    return rows, price


def build_orders(rng, customers, price):
    # day weights with seasonality and mild growth
    days, weights = [], []
    d = START
    while d <= END:
        growth = 1.0 + 0.25 * ((d - START).days / (END - START).days)
        weekend = 1.15 if d.weekday() >= 5 else 1.0
        days.append(d)
        weights.append(SEASON[d.month] * growth * weekend)
        d += dt.timedelta(days=1)

    # customer activity weights (some heavy buyers)
    cust_w = [rng.lognormvariate(0.0, 0.7) for _ in customers]
    order_dates = sorted(rng.choices(days, weights=weights, k=N_ORDERS))

    orders, items = [], []
    pids = sorted(price)
    for oid, od in enumerate(order_dates, start=1):
        # pick a customer whose signup is on/before the order date
        while True:
            c = rng.choices(customers, weights=cust_w, k=1)[0]
            if c[6] <= od.isoformat():
                break
        status = weighted(rng, STATUSES)
        if od >= END - dt.timedelta(days=10) and status == "completed":
            status = rng.choice(["shipped", "pending", "completed"])
        orders.append((oid, c[0], od.isoformat(), status))
        n_lines = rng.choices([1, 2, 3, 4], weights=[45, 30, 17, 8], k=1)[0]
        for pid in sorted(rng.sample(pids, n_lines)):
            qty = rng.choices([1, 2, 3, 4, 5], weights=[50, 25, 12, 8, 5], k=1)[0]
            if c[5] == "Enterprise":
                qty *= rng.choice([1, 2, 3])
            unit_price = round(price[pid] * rng.choice([1.0, 1.0, 1.0, 0.97, 1.03]), 2)
            items.append((oid, pid, qty, unit_price, rng.choice(DISCOUNTS)))
    return orders, items


def build_marketing(rng, customers, orders):
    campaigns = []
    cid = 0
    for region in ["EMEA", "AMER", "APAC"]:
        for theme in CAMPAIGN_THEMES:
            cid += 1
            channel = (
                CHANNELS[(cid * 3 + len(region)) % len(CHANNELS)]
                if rng.random() < 0.5
                else rng.choice(CHANNELS)
            )
            if theme == "Black Friday":
                start = dt.date(2025, 11, 10)
            elif theme == "Holiday Gifting":
                start = dt.date(2025, 12, 1)
            elif theme == "New Year Sale":
                start = dt.date(rng.choice([2025, 2026]), 1, 2)
            elif theme == "Spring Launch":
                start = dt.date(rng.choice([2025, 2026]), 3, rng.randint(1, 20))
            elif theme == "Summer Outdoors":
                start = dt.date(2025, 6, rng.randint(1, 20))
            elif theme == "Back to School":
                start = dt.date(2025, 8, rng.randint(1, 15))
            else:
                start = rand_date(rng, START, dt.date(2026, 4, 30))
            length = rng.randint(21, 75)
            end = min(start + dt.timedelta(days=length), END)
            year = start.year
            name = f"{region} {theme} {year} ({channel})"
            campaigns.append((cid, name, channel, start, end, region))

    spend_rows = []
    for cid, _, channel, start, end, region in campaigns:
        (cpm_lo, cpm_hi), (ctr_lo, ctr_hi) = CHANNEL_ECON[channel]
        base_impr = rng.randint(4_000, 30_000) * (1.4 if region == "AMER" else 1.0)
        cpm = rng.uniform(cpm_lo, cpm_hi)
        ctr = rng.uniform(ctr_lo, ctr_hi)
        d = start
        while d <= end:
            impr = int(base_impr * rng.uniform(0.6, 1.4))
            clicks = round(impr * ctr * rng.uniform(0.7, 1.3))
            spend = round(impr / 1000.0 * cpm * rng.uniform(0.85, 1.15), 2)
            spend_rows.append((cid, d, impr, clicks, spend))
            d += dt.timedelta(days=1)

    region_of = {c[0]: c[4] for c in customers}
    attributed = []
    for oid, cust_id, od_s, _status in orders:
        od = dt.date.fromisoformat(od_s)
        region = region_of[cust_id]
        # campaigns in the customer's region that were live in the 14 days before the order
        live = [
            c
            for c in campaigns
            if c[5] == region and c[3] <= od and c[4] >= od - dt.timedelta(days=14)
        ]
        if not live or rng.random() > 0.55:
            continue
        camp = rng.choice(live)
        lo = max(camp[3], od - dt.timedelta(days=14))
        hi = min(camp[4], od)
        touch_day = rand_date(rng, lo, hi)
        touch_ts = dt.datetime.combine(
            touch_day, dt.time(rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59))
        )
        attributed.append((oid, camp[0], touch_ts))
    return campaigns, spend_rows, attributed


def write_shop(customers, products, orders, items):
    SHOP_PATH.unlink(missing_ok=True)
    con = sqlite3.connect(SHOP_PATH)
    con.executescript(
        """
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
            country TEXT NOT NULL, region TEXT NOT NULL, segment TEXT NOT NULL,
            signup_date TEXT NOT NULL);
        CREATE TABLE products (
            id INTEGER PRIMARY KEY, sku TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
            category TEXT NOT NULL, unit_cost REAL NOT NULL);
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
            order_date TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE order_items (
            order_id INTEGER NOT NULL REFERENCES orders(id),
            product_id INTEGER NOT NULL REFERENCES products(id),
            quantity INTEGER NOT NULL, unit_price REAL NOT NULL, discount REAL NOT NULL,
            PRIMARY KEY (order_id, product_id));
        CREATE INDEX ix_orders_customer ON orders(customer_id);
        CREATE INDEX ix_orders_date ON orders(order_date);
        """
    )
    con.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?)", customers)
    con.executemany("INSERT INTO products VALUES (?,?,?,?,?)", products)
    con.executemany("INSERT INTO orders VALUES (?,?,?,?)", orders)
    con.executemany("INSERT INTO order_items VALUES (?,?,?,?,?)", items)
    con.commit()
    con.execute("VACUUM")
    con.close()


def write_marketing(campaigns, spend_rows, attributed):
    MKT_PATH.unlink(missing_ok=True)
    Path(str(MKT_PATH) + ".wal").unlink(missing_ok=True)
    con = duckdb.connect(str(MKT_PATH))
    con.execute(
        """
        CREATE TABLE campaigns (
            id INTEGER PRIMARY KEY, name VARCHAR NOT NULL, channel VARCHAR NOT NULL,
            start_date DATE NOT NULL, end_date DATE NOT NULL, region VARCHAR NOT NULL);
        CREATE TABLE ad_spend_daily (
            campaign_id INTEGER NOT NULL REFERENCES campaigns(id), date DATE NOT NULL,
            impressions BIGINT NOT NULL, clicks BIGINT NOT NULL, spend_usd DECIMAL(12,2) NOT NULL,
            PRIMARY KEY (campaign_id, date));
        CREATE TABLE attributed_orders (
            order_id INTEGER PRIMARY KEY, campaign_id INTEGER NOT NULL REFERENCES campaigns(id),
            touch_ts TIMESTAMP NOT NULL);
        """
    )
    con.executemany("INSERT INTO campaigns VALUES (?,?,?,?,?,?)", campaigns)
    con.executemany("INSERT INTO ad_spend_daily VALUES (?,?,?,?,?)", spend_rows)
    con.executemany("INSERT INTO attributed_orders VALUES (?,?,?)", attributed)
    con.execute("CHECKPOINT")
    con.close()


def main():
    DATA.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    customers = build_customers(rng)
    products, price = build_products(rng)
    orders, items = build_orders(rng, customers, price)
    campaigns, spend_rows, attributed = build_marketing(rng, customers, orders)
    write_shop(customers, products, orders, items)
    write_marketing(campaigns, spend_rows, attributed)
    print(
        f"shop.sqlite: customers={len(customers)} products={len(products)} "
        f"orders={len(orders)} order_items={len(items)}"
    )
    print(
        f"marketing.duckdb: campaigns={len(campaigns)} ad_spend_daily={len(spend_rows)} "
        f"attributed_orders={len(attributed)}"
    )
    for p in (SHOP_PATH, MKT_PATH):
        print(f"{p.relative_to(ROOT)}: {p.stat().st_size / 1024:.0f} KiB")


if __name__ == "__main__":
    main()
