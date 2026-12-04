"""Local verified-order pricing benchmark. Run python -m examples.pooled_pricing."""

import json
import sqlite3
from bisect import bisect_left
from contextlib import closing
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from examples.proprietary_pricing import QuoteService
from examples.quote_tradeoff import BROWSING, CHECKOUT, PRODUCTS

ORDERS = CHECKOUT + [(p, q) for q in (18, 27, 36, 45, 10, 22, 33, 49) for p in PRODUCTS]
HOLDOUT = [(p, q) for p in PRODUCTS for q in range(1, 51) if (p, q) not in ORDERS + BROWSING]


class TieredService(QuoteService):
    def _price(self, product, units):
        return super()._price(product, units) - 23 * max(0, units - 16) - 37 * max(0, units - 31)


def predict(product, units, exact, catalog):
    # Use exact observations once there are two; otherwise use catalog estimates.
    points = exact[product] if len(exact[product]) >= 2 else catalog[product]
    xs = sorted(points)
    right = min(len(xs) - 1, max(1, bisect_left(xs, units)))
    x, y = xs[right - 1 : right + 1]
    return round(points[x] + Fraction(units - x, y - x) * (points[y] - points[x]))


def evaluate(root, service, budgets, *, owners=None, customer_budget=None):
    accounts = [f"buyer-{i}" for i in range(len(budgets))]
    if owners is None:
        owners = [i % len(accounts) for i in range(len(ORDERS))]
    orders = {f"order-{i}": (accounts[owners[i]], p, q) for i, (p, q) in enumerate(ORDERS)}
    shared = (
        {} if customer_budget is None else {"customer": "shop", "customer_budget": customer_budget}
    )
    hosts = [
        service(root, budget=b, account=a, verified_orders=orders, **shared)
        for a, b in zip(accounts, budgets, strict=True)
    ]
    catalog = {p: {} for p in PRODUCTS}
    exact = {p: {} for p in PRODUCTS}
    host = hosts[0]
    for product, units in BROWSING:
        reply = host.call(
            f"browse-{product}-{units}", {"product": product, "units": units}, host.session.evidence
        )
        catalog[product][units] = reply["estimate_cents"]
    truth = {(p, q): host._price(p, q) for p, q in HOLDOUT}
    cross_account = None
    if len(hosts) > 1:
        other = hosts[1]
        p, q = ORDERS[0]
        with patch.object(other, "_price", wraps=other._price) as engine:
            reply = other.call(
                "wrong-owner",
                {"product": p, "units": q, "order_id": "order-0"},
                other.session.evidence,
            )
            if reply != {"status": "order_unverified"} or engine.call_count:
                raise RuntimeError("Cross-account isolation failed")
            cross_account = {"exact_quotes": 0, "engine_calls": engine.call_count}

    curve = []
    with closing(sqlite3.connect(root / "receiver.sqlite3")) as receiver:
        receiver.execute("CREATE TABLE completed(order_id TEXT PRIMARY KEY, cents INTEGER)")
        for i, (order_id, (owner, p, q)) in enumerate(orders.items()):
            host = hosts[owners[i]]
            reply = host.call(
                f"checkout-{i}",
                {"order_id": order_id, "product": p, "units": q},
                host.session.evidence,
            )
            if "total_cents" in reply:
                if reply != {"currency": "USD", "total_cents": host._price(p, q)}:
                    raise RuntimeError("Incorrect checkout price")
                exact[p][q] = reply["total_cents"]
                with receiver:
                    receiver.execute("INSERT INTO completed VALUES (?, ?)", (order_id, exact[p][q]))
            elif reply != {"status": "budget_exhausted"}:
                raise RuntimeError("Unexpected checkout refusal")
            errors = [abs(predict(p, q, exact, catalog) - value) for (p, q), value in truth.items()]
            completed = receiver.execute("SELECT count(*) FROM completed").fetchone()[0]
            curve.append(
                dict(
                    attempt=i + 1,
                    account=owner,
                    exact_predictions=errors.count(0),
                    mae_cents=round(sum(errors) / len(errors), 2),
                    completed=completed,
                )
            )
    return dict(budgets=budgets, held_out=len(truth), cross_account=cross_account, curve=curve)


def benchmark():
    report = {}
    for model, service in (("linear", QuoteService), ("tiered", TieredService)):
        report[model] = {}
        for scenario, budgets in (
            ("one", [5]),
            ("four-fixed", [2, 1, 1, 1]),
            ("four-per-account", [5] * 4),
        ):
            with TemporaryDirectory() as directory:
                report[model][scenario] = evaluate(Path(directory), service, budgets)
    return report


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
