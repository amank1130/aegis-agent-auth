"""Compare shared and fixed budgets under uneven demand. Run python -m examples.shared_pricing."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from examples.pooled_pricing import ORDERS, TieredService, evaluate
from examples.proprietary_pricing import QuoteService


def benchmark():
    owners = [0] * len(ORDERS)
    for buyer, index in enumerate((2, 7, 14), start=1):
        owners[index] = buyer
    results = {}
    for model, service in (("linear", QuoteService), ("tiered", TieredService)):
        results[model] = {}
        for mode, budgets, cap in (
            ("fixed", [2, 2, 1, 1], None),
            ("dynamic", [5] * 4, 6),
            ("per-buyer", [5] * 4, None),
        ):
            with TemporaryDirectory() as directory:
                run = evaluate(
                    Path(directory), service, budgets, owners=owners, customer_budget=cap
                )
                results[model][mode] = dict(customer_cap=cap, **run)
    return results


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
