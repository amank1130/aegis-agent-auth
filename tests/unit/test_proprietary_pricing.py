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
from examples.quote_tradeoff import evaluate


class PricingBenchmarkTests(unittest.TestCase):
    def test_published_benchmark_matches_independent_runs(self):
        report = (
            Path(__file__).resolve().parents[2] / "docs/benchmark-results/pricing-tradeoff.json"
        )
        expected = json.loads(report.read_bytes())
        for bound, name in ((False, "exact-on-demand"), (True, "order-bound")):
            with self.subTest(workflow=name), tempfile.TemporaryDirectory() as directory:
                self.assertEqual(evaluate(Path(directory), bound), expected[name])


class PricingTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = QuoteService(self.directory)
        self.args = {"product": "standard", "units": 2}

    def test_disclosure_and_legitimate_workload(self):
        with patch.object(self.host, "_price", wraps=self.host._price) as engine:
            for action, args, evidence in (
                ("formula", self.args, self.host.session.evidence),
                ("cost_table", self.args, self.host.session.evidence),
                ("debug", self.args, self.host.session.evidence),
                ("quote", dict(self.args, debug=True), self.host.session.evidence),
                ("quote", self.args, "buyer"),
            ):
                self.assertEqual(
                    self.host.call("query", args, evidence, action=action),
                    {"status": "unavailable"},
                )
            engine.assert_not_called()
            for i in range(5):
                self.assertEqual(
                    self.host.call(f"normal-{i}", self.args, self.host.session.evidence),
                    {"currency": "USD", "total_cents": 1074},
                )
            self.assertEqual(
                self.host.call("sixth", self.args, self.host.session.evidence),
                {"status": "budget_exhausted"},
            )
            self.assertEqual(engine.call_count, 5)

    def test_concurrent_verified_account_across_hosts_and_restart(self):
        second = QuoteService(self.directory)
        barrier = Barrier(8)

        def request(i):
            host = second if i % 2 else self.host
            barrier.wait(timeout=15)
            return host.call(f"parallel-{i}", self.args, host.session.evidence)

        with patch.object(QuoteService, "_price", autospec=True, return_value=1074) as engine:
            with ThreadPoolExecutor(max_workers=8) as pool:
                answers = list(pool.map(request, range(8)))
            self.assertEqual(answers.count({"currency": "USD", "total_cents": 1074}), 5, answers)
            self.assertEqual(answers.count({"status": "budget_exhausted"}), 3, answers)
            restarted = QuoteService(self.directory)
            self.assertEqual(
                restarted.call("restart", self.args, restarted.session.evidence),
                {"status": "budget_exhausted"},
            )
            self.assertEqual(engine.call_count, 5)

    def test_audit_lock_before_and_after_pricing(self):
        def remaining():
            with closing(sqlite3.connect(self.host.database)) as db:
                return db.execute("SELECT remaining FROM usage").fetchone()[0]

        def quote(operation):
            return self.host.call(operation, self.args, self.host.session.evidence)

        with closing(sqlite3.connect(self.directory / "audit.sqlite3")) as writer:
            writer.execute("BEGIN IMMEDIATE")
            with patch.object(self.host, "_price") as engine:
                self.assertEqual(quote("before"), {"status": "audit_unavailable"})
                engine.assert_not_called()
            self.assertEqual(remaining(), 5)
            writer.rollback()

            def price_then_lock(product, units):
                writer.execute("BEGIN IMMEDIATE")
                return 1074

            with patch.object(self.host, "_price", side_effect=price_then_lock) as engine:
                self.assertEqual(quote("after"), {"status": "outcome_uncertain"})
                engine.assert_called_once_with("standard", 2)
            self.assertEqual(remaining(), 4)
        restarted = QuoteService(self.directory)
        with patch.object(restarted, "_price") as engine:
            self.assertEqual(
                restarted.call("after", self.args, restarted.session.evidence),
                {"currency": "USD", "total_cents": 1074},
            )
            engine.assert_not_called()
        self.assertEqual(remaining(), 4)

    def test_order_binding_before_exact_engine(self):
        records = {"mine": ("buyer", "standard", 2), "theirs": ("other", "standard", 2)}
        host = QuoteService(self.directory, verified_orders=records)
        with patch.object(host, "_price", wraps=host._price) as engine:
            for args in (
                dict(self.args, order_id="invented"),
                dict(self.args, order_id="theirs"),
                dict(self.args, order_id="mine", units=3),
                dict(self.args, order_id="mine", product="premium"),
            ):
                self.assertEqual(
                    host.call("test", args, host.session.evidence), {"status": "order_unverified"}
                )
            self.assertEqual(
                host.call("browse", self.args, host.session.evidence),
                {"currency": "USD", "estimate_cents": 1100},
            )
            engine.assert_not_called()
            self.assertEqual(
                host.call("buy", dict(self.args, order_id="mine"), host.session.evidence),
                {"currency": "USD", "total_cents": 1074},
            )
            engine.assert_called_once()
