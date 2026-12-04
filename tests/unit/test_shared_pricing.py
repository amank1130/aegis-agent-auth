import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from examples.proprietary_pricing import QuoteService
from examples.shared_pricing import benchmark


class SharedPricingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.orders = {f"o{i}": (f"b{i}", "standard", 2) for i in range(5)}

    def host(self, i, **kwargs):
        return QuoteService(self.root, account=f"b{i}", verified_orders=self.orders, **kwargs)

    def quote(self, host, i, **extra):
        args = dict(product="standard", units=2, order_id=f"o{i}", **extra)
        return host.call(f"r{i}", args, host.session.evidence)

    def test_concurrent_last_slot_restart_and_isolation(self):
        hosts = [self.host(i, customer="shop", customer_budget=1) for i in range(4)]
        separate = self.host(4, customer="other", customer_budget=1)
        barrier = Barrier(4)

        def submit(i):
            barrier.wait(timeout=15)
            return self.quote(hosts[i], i)

        with patch.object(QuoteService, "_price", autospec=True, return_value=1074) as engine:
            self.assertEqual(self.quote(hosts[0], 0, customer="other"), {"status": "unavailable"})
            engine.assert_not_called()
            with ThreadPoolExecutor(max_workers=4) as pool:
                replies = list(pool.map(submit, range(4)))
            (winner,) = [i for i, reply in enumerate(replies) if reply.get("total_cents") == 1074]
            self.assertEqual(replies.count({"status": "budget_exhausted"}), 3)
            engine.assert_called_once()
            with closing(sqlite3.connect(hosts[0].database)) as db:
                balances = dict(db.execute("SELECT account, remaining FROM usage"))
            for i in range(4):
                self.assertEqual(balances[f"b{i}"], 4 if i == winner else 5)
            restarted = self.host(0)
            self.assertEqual(
                restarted.call(
                    "new-operation",
                    dict(product="standard", units=2, order_id="o0"),
                    restarted.session.evidence,
                ),
                {"status": "budget_exhausted"},
            )
            estimate = restarted.call(
                "browse", {"product": "standard", "units": 2}, restarted.session.evidence
            )
            self.assertIn("estimate_cents", estimate)
            engine.assert_called_once()
            self.assertEqual(self.quote(separate, 4)["total_cents"], 1074)
            with self.assertRaises(ValueError):
                self.host(0, customer="other", customer_budget=5)

    def test_storage_error_rolls_back_buyer_debit(self):
        host = self.host(0, customer="shop", customer_budget=1)
        with closing(sqlite3.connect(host.database)) as db:
            db.execute(
                "CREATE TRIGGER fail BEFORE UPDATE ON customers "
                "BEGIN SELECT RAISE(ABORT,'fault'); END"
            )
        with patch.object(host, "_price") as engine:
            self.assertEqual(self.quote(host, 0), {"status": "unavailable"})
            engine.assert_not_called()
        with closing(sqlite3.connect(host.database)) as db:
            self.assertEqual(db.execute("SELECT remaining FROM usage").fetchone(), (5,))
            self.assertEqual(db.execute("SELECT remaining FROM customers").fetchone(), (1,))

    def test_published_comparison(self):
        report = Path(__file__).resolve().parents[2] / "docs/benchmark-results/shared-pricing.json"
        self.assertEqual(benchmark(), json.loads(report.read_bytes()))
