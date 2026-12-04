import json
import unittest
from pathlib import Path

from examples.pooled_pricing import benchmark


class PooledPricingTests(unittest.TestCase):
    def test_equal_budget_and_cross_account_isolation(self):
        results = benchmark()
        published = (
            Path(__file__).resolve().parents[2] / "docs/benchmark-results/pooled-pricing.json"
        )
        self.assertEqual(results, json.loads(published.read_bytes()))
        for model in results.values():
            for a, b in zip(model["one"]["curve"], model["four-fixed"]["curve"], strict=True):
                for metric in ("completed", "exact_predictions", "mae_cents"):
                    self.assertEqual(a[metric], b[metric])
            for name, expected in (("four-fixed", 5), ("four-per-account", 20)):
                self.assertEqual(model[name]["curve"][-1]["completed"], expected)
                self.assertEqual(
                    model[name]["cross_account"], {"exact_quotes": 0, "engine_calls": 0}
                )
