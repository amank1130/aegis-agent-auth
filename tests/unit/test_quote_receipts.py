import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from aegis import load_policy
from examples.proprietary_pricing import QuoteService


class QuoteReceiptTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.orders = {"a": ("buyer", "standard", 2), "b": ("buyer", "standard", 2)}
        self.args = dict(product="standard", units=2, order_id="a")
        self.host = self.host_for(self.orders)

    def host_for(self, orders, account="buyer"):
        return QuoteService(
            self.root, verified_orders=orders, account=account, customer="shop", customer_budget=3
        )

    def call(self, host):
        return host.call("same", self.args, host.session.evidence)

    def balances(self):
        with closing(sqlite3.connect(self.host.database)) as db:
            return (
                db.execute("SELECT remaining FROM usage WHERE account='buyer'").fetchone()[0],
                db.execute("SELECT remaining FROM customers").fetchone()[0],
            )

    def test_concurrent_retry_across_hosts(self):
        hosts = [self.host, self.host_for(self.orders)]
        barrier = Barrier(8)

        def submit(i):
            barrier.wait(timeout=15)
            return self.call(hosts[i % 2])

        price = {"currency": "USD", "total_cents": 1074}
        with patch.object(QuoteService, "_price", autospec=True, return_value=1074) as engine:
            with ThreadPoolExecutor(max_workers=8) as pool:
                replies = list(pool.map(submit, range(8)))
            self.assertIn(price, replies)
            for reply in replies:
                self.assertIn(reply, (price, {"status": "operation_unresolved"}))
            self.assertEqual(self.call(self.host_for(self.orders)), price)
            engine.assert_called_once()
        self.assertEqual(self.balances(), (4, 2))

    def test_recovery_rechecks_order_identity_and_binding(self):
        self.assertIn("total_cents", self.call(self.host))
        with patch(
            "examples.proprietary_pricing.load_policy",
            side_effect=lambda text: load_policy(text.replace("effect: ALLOW", "effect: DENY")),
        ):
            denied = self.host_for(self.orders)
        self.assertEqual(self.call(denied), {"status": "unavailable"})
        with patch.object(QuoteService, "_price") as engine:
            self.assertEqual(self.call(self.host_for({})), {"status": "order_unverified"})
            self.assertEqual(
                self.call(self.host_for(self.orders, "other")), {"status": "order_unverified"}
            )
            self.assertEqual(self.host.call("same", self.args, object()), {"status": "unavailable"})
            for changes, orders in (
                ({"order_id": "b"}, self.orders),
                ({"units": 3}, {"a": ("buyer", "standard", 3)}),
            ):
                host = self.host_for(orders)
                self.assertEqual(
                    host.call("same", self.args | changes, host.session.evidence),
                    {"status": "operation_mismatch"},
                )
            engine.assert_not_called()
        self.assertEqual(self.balances(), (4, 2))

    def test_interrupted_reservation_survives_restart(self):
        child = """
import os, sys
from pathlib import Path
from examples.proprietary_pricing import QuoteService
host = QuoteService(Path(sys.argv[1]), verified_orders={"a": ("buyer", "standard", 2)})
host._price = lambda product, units: os._exit(73)
host.call("same", dict(product="standard", units=2, order_id="a"), host.session.evidence)
"""
        run = subprocess.run([sys.executable, "-c", child, str(self.root)], timeout=30)
        self.assertEqual(run.returncode, 73)
        restarted = self.host_for(self.orders)
        with patch.object(restarted, "_price") as engine:
            self.assertEqual(self.call(restarted), {"status": "operation_unresolved"})
            engine.assert_not_called()
        self.assertEqual(self.balances(), (4, 2))
