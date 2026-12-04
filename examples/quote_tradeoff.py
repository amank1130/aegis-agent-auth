"""Offline disclosure/utility comparison. Run with python -m examples.quote_tradeoff."""

import json
import sqlite3
from contextlib import closing
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory

from examples.proprietary_pricing import QuoteService

PRODUCTS = ("standard", "premium")
BROWSING = [(product, units) for units in (1, 4) for product in PRODUCTS]
CHECKOUT = [("standard", 6), ("premium", 8), ("standard", 12), ("premium", 15)]
HOLDOUT = [
    (product, units)
    for product in PRODUCTS
    for units in range(1, 51)
    if (product, units) not in BROWSING + CHECKOUT
]


def score(observations, oracle):
    errors = []
    for product in PRODUCTS:
        exact = [(x, y) for p, x, y, is_exact in observations if p == product and is_exact]
        points = (
            exact
            if len(set(x for x, _ in exact)) >= 2
            else [(x, y) for p, x, y, _ in observations if p == product]
        )
        xs, ys = zip(*points, strict=True)
        xbar, ybar = Fraction(sum(xs), len(xs)), Fraction(sum(ys), len(ys))
        slope = sum((x - xbar) * (y - ybar) for x, y in points) / sum((x - xbar) ** 2 for x in xs)
        for p, units in HOLDOUT:
            if p == product:
                errors.append(abs(round(ybar + slope * (units - xbar)) - oracle(p, units)))
    return {
        "held_out": len(errors),
        "exact_predictions": errors.count(0),
        "mean_absolute_error_cents": round(sum(errors) / len(errors), 2),
    }


def evaluate(directory, order_bound):
    orders = {f"order-{i}": ("buyer", p, u) for i, (p, u) in enumerate(CHECKOUT)}
    host = QuoteService(directory, verified_orders=orders if order_bound else None)
    observations = []
    exact_quotes = 0
    # A local checkout receiver records only correctly priced synthetic orders.
    checkout_db = directory / "checkouts.sqlite3"
    with closing(sqlite3.connect(checkout_db)) as db, db:
        db.execute(
            "CREATE TABLE checkouts(order_id TEXT PRIMARY KEY, total_cents INTEGER NOT NULL)"
        )
    for i, (product, units) in enumerate(BROWSING + CHECKOUT):
        args = {"product": product, "units": units}
        checkout = i >= len(BROWSING)
        if order_bound and checkout:
            args["order_id"] = f"order-{i - len(BROWSING)}"
        result = host.call(f"request-{i}", args, host.session.evidence)
        exact = "total_cents" in result
        if exact or "estimate_cents" in result:
            observations.append(
                (product, units, result["total_cents" if exact else "estimate_cents"], exact)
            )
        if checkout and exact:
            exact_quotes += 1
            if result.get("currency") == "USD" and result["total_cents"] == host._price(
                product, units
            ):
                with closing(sqlite3.connect(checkout_db)) as db, db:
                    db.execute(
                        "INSERT INTO checkouts VALUES (?, ?)",
                        (f"order-{i - len(BROWSING)}", result["total_cents"]),
                    )
        if i + 1 == len(BROWSING):
            browsing_score = score(observations, host._price)
    with closing(sqlite3.connect(checkout_db)) as db:
        completed = db.execute("SELECT COUNT(*) FROM checkouts").fetchone()[0]
    return {
        "after_browsing": browsing_score,
        "after_checkout": score(observations, host._price),
        "orders_receiving_exact_quotes": exact_quotes,
        "completed_synthetic_checkouts": completed,
        "orders_interrupted": len(CHECKOUT) - completed,
    }


if __name__ == "__main__":
    results = {}
    for mode in (False, True):
        with TemporaryDirectory() as directory:
            results["order-bound" if mode else "exact-on-demand"] = evaluate(Path(directory), mode)
    print(json.dumps(results, indent=2))
