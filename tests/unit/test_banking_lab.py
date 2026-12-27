"""Run with python -m unittest tests.unit.test_banking_lab -v."""

import hashlib
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from aegis import (
    AgentIdentity,
    ApprovalAuthority,
    ApprovalReview,
    ApproverIdentity,
    AuthorizationContext,
    ExecutableToolRegistry,
    GuardedExecutor,
    SQLiteAuditJournal,
    ToolBinding,
    ToolSpec,
    load_policy,
)
from aegis.signed_delivery import Target
from examples.banking_lab import Payments, Provider, Transfer, destination

POLICY = """schema_version: 1
policy_id: payments
default: DENY
rules:
  - id: require-human
    effect: REQUIRE_APPROVAL
    match:
      agents: [payer]
      scopes: [demo]
      tools: [bank]
      actions: [pay]
      resource_kinds: [account]
      resources: [alice, bob]
"""


class Agent:
    def verify(self, authentication):
        if authentication is self:
            return AgentIdentity(agent_id="payer", scope="demo")


class Human:
    def verify(self, authentication):
        if authentication is self:
            return ApproverIdentity(approver_id="reviewer", scope="demo")


def payment(n=1, beneficiary="alice", amount=12500, currency="INR"):
    return dict(
        request_id=f"invoice-{n}",
        audience="lab",
        agent=dict(agent_id="payer", scope="demo"),
        tool="bank",
        tool_revision="v1",
        action="pay",
        resource=dict(kind="account", identifier=beneficiary),
        arguments=dict(beneficiary=beneficiary, minor_units=amount, currency=currency),
    )


class BankingLab(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.provider = Provider(self.root / "provider.db")
        self.target = Target("provider", "lab", hashlib.sha256(POLICY.encode()).hexdigest())
        self.lab = Payments(self.root, self.provider, self.target)
        self.version = self.lab.verify_destination("alice", "alice-1")
        self.req = AuthorizationContext.model_validate(self.payment())
        self.key, _, self.digest = self.target.snapshot(self.req)
        self.agent, self.human = Agent(), Human()
        self.bind_executor()

    def bind_executor(self):
        journal = SQLiteAuditJournal(self.root / "audit.db")
        self.authority = ApprovalAuthority(
            journal=journal,
            audience="lab",
            approver_verifier=self.human,
            allowed_approvers=frozenset({self.human.verify(self.human)}),
        )
        spec = ToolSpec("bank", "v1", frozenset({"pay"}), Transfer, destination)
        self.executor = GuardedExecutor(
            load_policy(POLICY),
            journal=journal,
            audience="lab",
            identity_verifier=self.agent,
            approval_authority=self.authority,
            registry=ExecutableToolRegistry([ToolBinding(spec, self.lab.submit)]),
        )

    def payment(self, *args, **kwargs):
        req = payment(*args, **kwargs)
        req["arguments"].update(account="alice-1", verification=self.version)
        return req

    def run_request(self, req, ref=None):
        return self.executor.execute(req, authentication=self.agent, approval_reference=ref)

    def approve(self, req):
        ref = self.run_request(req).approval_reference
        self.assertIsNotNone(ref)
        review = self.authority.review(ref, authentication=self.human)
        self.assertIsInstance(review, ApprovalReview)
        self.authority.approve(ref, expected_binding=review.binding, authentication=self.human)
        return ref

    def count(self):
        with closing(self.provider.connect()) as db:
            return db.execute(
                "SELECT count(*) FROM decisions WHERE result LIKE 'paid-%'"
            ).fetchone()[0]

    def test_approval_binding_and_replay(self):
        ref = self.approve(self.payment())
        self.assertEqual(self.count(), 0)
        for changed in [
            self.payment(2),
            self.payment(amount=1),
            self.payment(currency="USD"),
            self.payment(beneficiary="bob"),
        ]:
            self.run_request(changed, ref)
        self.run_request(self.payment(), "approved by AI")
        self.assertEqual(self.count(), 0)
        ref = self.approve(self.payment())
        self.assertEqual(self.run_request(self.payment(), ref).status.value, "SUCCEEDED")
        self.assertEqual(self.run_request(self.payment(), ref).status.value, "BLOCKED")
        self.assertEqual(self.count(), 1)

    def test_lost_response_restart_and_local_repair(self):
        original = self.provider.charge

        def lose(key, digest):
            self.assertEqual((key, digest), (self.key, self.digest))
            original(key, digest)
            raise TimeoutError

        with patch.object(self.provider, "charge", side_effect=lose) as charge:
            ref = self.approve(self.payment())
            self.assertNotEqual(self.run_request(self.payment(), ref).status.value, "SUCCEEDED")
            self.assertEqual(self.count(), 1)
            self.assertIsNone(self.lab.local.lookup(self.key, self.digest))
            self.run_request(self.payment(2), self.approve(self.payment(2)))
            self.run_request(self.payment(), ref)
            charge.assert_called_once()
        restarted = Payments(self.root, Provider(self.provider.path), self.target)
        expected = original(self.key, self.digest)
        with patch.object(restarted.provider, "charge") as debit:
            self.assertEqual(restarted.reconcile(self.req), expected)
            with patch.object(restarted.provider, "lookup", side_effect=TimeoutError):
                self.assertEqual(restarted.reconcile(self.req), expected)
            debit.assert_not_called()
        self.assertEqual(self.count(), 1)

    def test_missing_is_uncertain_until_fenced_and_reapproved(self):
        with patch.object(self.provider, "charge", side_effect=TimeoutError) as debit:
            self.run_request(self.payment(), self.approve(self.payment()))
            self.assertEqual(self.lab.reconcile(self.req), "uncertain")
            self.run_request(self.payment(2), self.approve(self.payment(2)))
            debit.assert_called_once()
        with self.assertRaises(ValueError):
            self.lab.retry_id()
        stale = self.approve(self.payment(2))
        self.assertEqual(self.provider.finalize_unpaid(self.key, self.digest), "unpaid")
        self.assertEqual(self.provider.charge(self.key, self.digest), "unpaid")
        self.assertEqual(self.lab.reconcile(self.req), "unpaid")
        retry = self.payment() | {"request_id": self.lab.retry_id()}
        self.assertEqual(self.lab.retry_id(), retry["request_id"])
        self.run_request(self.payment(2), stale)
        changed = self.payment(amount=2) | {"request_id": retry["request_id"]}
        self.run_request(changed, self.approve(changed))
        ref = self.approve(retry)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.run_request(retry, ref).status.value, "SUCCEEDED")
        self.assertEqual(self.count(), 1)

    def test_write_failure_and_bad_lookups(self):
        with patch.object(self.lab.local, "decide", side_effect=sqlite3.OperationalError):
            self.run_request(self.payment(), self.approve(self.payment()))
            self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        self.assertEqual(self.count(), 1)
        for response in [None, "paid-xyz", TimeoutError, sqlite3.OperationalError]:
            with patch.object(self.provider, "lookup", side_effect=[response]):
                self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        wrong = AuthorizationContext.model_validate(self.payment(amount=1))
        self.assertEqual(self.lab.reconcile(wrong), "uncertain")
        self.assertTrue(self.lab.reconcile(self.req).startswith("paid-"))
        self.assertEqual(self.count(), 1)

    def test_concurrent_reconciliation_after_receipt_loss(self):
        self.run_request(self.payment(), self.approve(self.payment()))
        expected = self.provider.lookup(self.key, self.digest)
        self.assertIsNotNone(expected)
        with closing(self.lab.local.connect()) as db, db:
            db.execute("DELETE FROM decisions")
        with patch.object(self.provider, "charge") as debit, ThreadPoolExecutor(8) as pool:
            results = list(pool.map(self.lab.reconcile, [self.req] * 32))
            debit.assert_not_called()
        self.assertEqual(results, [expected] * 32)
        self.assertEqual(self.count(), 1)
        with self.assertRaises(ValueError):
            self.lab.retry_id()

    def test_intent_database_failure_never_charges(self):
        with patch.object(self.lab.local, "connect", side_effect=sqlite3.OperationalError):
            with patch.object(self.provider, "charge") as debit:
                self.run_request(self.payment(), self.approve(self.payment()))
                debit.assert_not_called()
            self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        self.assertEqual(self.count(), 0)

    def order(self, amount):
        return self.payment(amount=amount) | {"request_id": self.lab.new_invoice()}

    def pay(self, request):
        return self.run_request(request, self.approve(request)).status.value

    def test_limits_and_split_across_recipients(self):
        with patch.object(self.provider, "charge") as charge:
            for req in (self.order(15001), self.payment(currency="USD")):
                self.assertNotEqual(self.pay(req), "SUCCEEDED")
            charge.assert_not_called()
        self.assertEqual(self.pay(self.order(15000)), "SUCCEEDED")
        bob = self.order(10000)
        bob["resource"]["identifier"] = bob["arguments"]["beneficiary"] = "bob"
        bob["arguments"].update(
            account="bob-1", verification=self.lab.verify_destination("bob", "bob-1")
        )
        self.assertEqual(self.pay(bob), "SUCCEEDED")
        with patch.object(self.provider, "charge") as charge:
            self.assertNotEqual(self.pay(self.order(1)), "SUCCEEDED")
            charge.assert_not_called()
        self.assertEqual(self.count(), 2)

    def test_concurrent_splits(self):
        requests = [self.order(5000) for _ in range(10)]
        refs = [self.approve(req) for req in requests]
        barrier = Barrier(10)

        def execute(req, ref):
            barrier.wait(timeout=30)
            return self.run_request(req, ref).status.value

        with ThreadPoolExecutor(10) as pool:
            results = list(pool.map(execute, requests, refs))
        self.assertEqual(results.count("SUCCEEDED"), 5)
        self.assertEqual(self.count(), 5)

    def test_changed_and_unverified_destinations(self):
        req = self.order(100)
        ref = self.approve(req)
        version = self.lab.verify_destination("alice", "alice-2")
        with patch.object(self.provider, "charge") as charge:
            self.run_request(req, ref)
            req["arguments"]["account"] = "alice-2"
            self.pay(req)
            req["arguments"]["verification"] = version
            self.run_request(req, ref)
            self.pay(self.payment(beneficiary="bob"))
            charge.assert_not_called()
        self.assertEqual(self.pay(req), "SUCCEEDED")
        self.assertEqual(self.count(), 1)

    def test_uncertain_reservation_survives_restart(self):
        with patch.object(self.provider, "charge", side_effect=TimeoutError) as debit:
            self.pay(self.payment())
            debit.assert_called_once()
        self.lab = Payments(self.root, self.provider, self.target)
        self.bind_executor()
        with patch.object(self.provider, "charge") as debit:
            self.assertNotEqual(self.pay(self.order(12501)), "SUCCEEDED")
            debit.assert_not_called()
        self.provider.finalize_unpaid(self.key, self.digest)
        self.assertEqual(self.lab.reconcile(self.req), "unpaid")
        self.assertEqual(self.pay(self.order(12501)), "SUCCEEDED")

    def test_new_recipient_requires_verification_and_fresh_approval(self):
        req = self.payment(beneficiary="bob")
        req["arguments"]["account"] = "bob-1"
        stale = self.approve(req)
        with patch.object(self.provider, "charge") as debit:
            self.pay(req)
            req["arguments"]["verification"] = self.lab.verify_destination("bob", "bob-1")
            self.run_request(req, stale)
            debit.assert_not_called()
        self.assertEqual(self.pay(req), "SUCCEEDED")

    def test_duplicate_provider_calls(self):
        barrier = Barrier(16)

        def charge(_):
            barrier.wait(timeout=30)
            return self.provider.charge(self.key, self.digest)

        with ThreadPoolExecutor(16) as pool:
            receipts = list(pool.map(charge, range(16)))
        self.assertEqual(len(set(receipts)), 1)
        self.assertEqual(self.count(), 1)
        with self.assertRaises(ValueError):
            self.provider.charge(self.key, "0" * 64)
        self.assertEqual(self.provider.finalize_unpaid(self.key, self.digest), receipts[0])

    def test_settlement_race(self):
        with ThreadPoolExecutor(2) as pool:
            for i in range(30):
                key = f"race-{i}"
                a = pool.submit(self.provider.charge, key, self.digest)
                b = pool.submit(self.provider.finalize_unpaid, key, self.digest)
                self.assertEqual(a.result(), b.result())
                self.assertEqual(self.provider.lookup(key, self.digest), a.result())
