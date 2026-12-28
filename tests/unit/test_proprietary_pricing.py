import json
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from aegis import SQLiteAuditJournal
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
        self.check_concurrent_quotes()

    def test_slow_commits_across_hosts(self):
        commit = SQLiteAuditJournal._commit

        def slow_commit(journal, db):
            time.sleep(0.17)
            commit(journal, db)

        with patch.object(SQLiteAuditJournal, "_commit", slow_commit):
            self.check_concurrent_quotes()
        events = SQLiteAuditJournal(self.directory / "audit.sqlite3").read_events()
        self.assertEqual(len(events), 18)
        self.assertEqual(len({event.attempt_id for event in events}), 9)
        for event in events:
            pair = [e.kind.value for e in events if e.attempt_id == event.attempt_id]
            self.assertEqual(pair, ["ADMISSION", "TOOL_SUCCEEDED"])

    def check_concurrent_quotes(self):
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

    def test_slot_timeout_does_not_spend_or_block_another_journal(self):
        second = QuoteService(self.directory)
        journal = SQLiteAuditJournal(self.directory / "audit.sqlite3", serialize_appends=True)
        with tempfile.TemporaryDirectory() as other:
            independent = QuoteService(Path(other))
            with journal._write_slot(), patch("aegis.audit.journal._WAIT_SECONDS", 0.05):
                with patch.object(second, "_price") as engine:
                    result = second.call("busy", self.args, second.session.evidence)
                    self.assertEqual(result, {"status": "audit_unavailable"})
                    engine.assert_not_called()
                self.assertEqual(
                    independent.call("other", self.args, independent.session.evidence),
                    {"currency": "USD", "total_cents": 1074},
                )
        self.assertEqual(journal.read_events(), ())
        with closing(sqlite3.connect(self.host.database)) as db:
            self.assertEqual(db.execute("SELECT remaining FROM usage").fetchone(), (5,))
        self.assertEqual(
            second.call("recovered", self.args, second.session.evidence),
            {"currency": "USD", "total_cents": 1074},
        )

    def test_commit_error_releases_slot_without_retry(self):
        with patch.object(
            SQLiteAuditJournal, "_commit", side_effect=sqlite3.OperationalError
        ) as save:
            with patch.object(self.host, "_price") as engine:
                result = self.host.call("error", self.args, self.host.session.evidence)
                self.assertEqual(result, {"status": "audit_unavailable"})
                engine.assert_not_called()
                save.assert_called_once()
        journal = SQLiteAuditJournal(self.directory / "audit.sqlite3")
        self.assertEqual(journal.read_events(), ())
        self.assertEqual(
            self.host.call("after", self.args, self.host.session.evidence),
            {"currency": "USD", "total_cents": 1074},
        )

    def test_writer_slot_released_before_pricing(self):
        second = QuoteService(self.directory)
        barrier = Barrier(2)

        def calculate(*args):
            barrier.wait(timeout=10)
            return 1074

        with patch.object(QuoteService, "_price", calculate), ThreadPoolExecutor(2) as pool:
            futures = [
                pool.submit(host.call, key, self.args, host.session.evidence)
                for host, key in [(self.host, "first"), (second, "second")]
            ]
            for future in futures:
                self.assertEqual(future.result(), {"currency": "USD", "total_cents": 1074})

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
