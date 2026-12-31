"""Run with python -m unittest tests.unit.test_banking_lab -v."""

import hashlib
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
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
from examples.banking_lab import (
    BankingHost,
    Controls,
    Payments,
    Provider,
    Ticket,
    Transfer,
    destination,
)
from examples.settlement_lab import LAG, MARGIN, SettlementReview, batch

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
        self.secret = secrets.token_bytes(32)
        self.time = 100000
        self.provider = Provider(self.root / "provider.db", self.secret, self.clock)
        self.target = Target("provider", "lab", hashlib.sha256(POLICY.encode()).hexdigest())
        self.lab = Payments(self.root, self.provider, self.target, self.secret, self.clock)
        self.version = self.lab.verify_destination("alice", "alice-1")
        self.req = AuthorizationContext.model_validate(self.payment())
        self.key, _, self.digest = self.target.snapshot(self.req)
        self.agent, self.human = Agent(), Human()
        self.checker, self.responder, self.recovery = object(), object(), object()
        self.controls = Controls(self.provider, self.target, self.verify_operator)
        self.bind_executor()

    def verify_operator(self, auth):
        for session, role in (
            (self.checker, "checker"),
            (self.responder, "responder"),
            (self.recovery, "recovery"),
            (self.human, "reviewer"),
        ):
            if auth is session:
                return ApproverIdentity(approver_id=role, scope="demo")
        return None

    def clock(self):
        return self.time

    def signed(self, key, digest, lifetime=7200):
        ticket = Ticket(
            key, digest, self.time, self.time + lifetime, b"", self.provider.epoch(), 12500
        )
        return replace(ticket, tag=ticket.mac(self.secret))

    def bind_executor(self, journal_name="audit.db"):
        journal = SQLiteAuditJournal(self.root / journal_name, serialize_appends=True)
        self.authority = ApprovalAuthority(
            journal=journal,
            audience="lab",
            approver_verifier=self.human,
            allowed_approvers=frozenset({self.human.verify(self.human)}),
        )
        spec = ToolSpec("bank", "v1", frozenset({"pay"}), Transfer, destination)
        self.executor = BankingHost(
            GuardedExecutor(
                load_policy(POLICY),
                journal=journal,
                audience="lab",
                identity_verifier=self.agent,
                approval_authority=self.authority,
                registry=ExecutableToolRegistry([ToolBinding(spec, self.lab.submit)]),
            )
        )

    def payment(self, *args, **kwargs):
        req = payment(*args, **kwargs)
        req["arguments"].update(
            account="alice-1", verification=self.version, epoch=self.provider.epoch()
        )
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

        def lose(ticket):
            self.assertEqual((ticket.key, ticket.digest), (self.key, self.digest))
            original(ticket)
            raise TimeoutError

        with patch.object(self.provider, "charge", side_effect=lose) as charge:
            ref = self.approve(self.payment())
            self.assertNotEqual(self.run_request(self.payment(), ref).status.value, "SUCCEEDED")
            self.assertEqual(self.count(), 1)
            self.assertIsNone(self.lab.local.lookup(self.key, self.digest))
            self.run_request(self.payment(2), self.approve(self.payment(2)))
            self.run_request(self.payment(), ref)
            charge.assert_called_once()
        restarted = Payments(
            self.root,
            Provider(self.provider.path, self.secret, self.clock),
            self.target,
            self.secret,
            self.clock,
        )
        expected = original(restarted.ticket(self.req))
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
        self.assertEqual(self.provider.charge(self.lab.ticket(self.req)), "unpaid")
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
        maximum = self.order(15000)
        self.controls.countersign(AuthorizationContext.model_validate(maximum), self.checker)
        self.assertEqual(self.pay(maximum), "SUCCEEDED")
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
            result = self.run_request(req, ref)
            return result.status.value, result.reason.value

        with ThreadPoolExecutor(10) as pool:
            results = list(pool.map(execute, requests, refs))
        self.assertEqual((results.count(("SUCCEEDED", "COMPLETED")), self.count()), (5, 5), results)
        self.assertEqual(results.count(("TOOL_FAILED", "TOOL_EXCEPTION")), 5, results)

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
        self.lab = Payments(self.root, self.provider, self.target, self.secret, self.clock)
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

    def test_independent_hosts_race_same_budget(self):
        barrier = Barrier(10)
        work = []
        for i in range(10):
            self.lab = Payments(self.root, self.provider, self.target, self.secret, self.clock)
            self.bind_executor(f"audit-{i}.db")
            req = self.order(5000)
            work.append((self.executor, req, self.approve(req)))

        def execute(item):
            host, req, ref = item
            barrier.wait(timeout=30)
            result = host.execute(req, authentication=self.agent, approval_reference=ref)
            return result.status.value, result.reason.value

        with ThreadPoolExecutor(10) as pool:
            results = list(pool.map(execute, work))
        self.assertEqual((results.count(("SUCCEEDED", "COMPLETED")), self.count()), (5, 5), results)
        self.assertEqual(results.count(("TOOL_FAILED", "TOOL_EXCEPTION")), 5, results)

    def pending_ticket(self):
        with patch.object(self.provider, "charge", side_effect=TimeoutError):
            self.pay(self.payment())
        return self.lab.ticket(self.req)

    def test_void_survives_restart_and_hour_delay(self):
        ticket = self.pending_ticket()
        self.assertEqual(self.provider.finalize_unpaid(self.key, self.digest), "unpaid")
        self.time += 3600
        provider = Provider(self.provider.path, self.secret, self.clock)
        lab = Payments(self.root, provider, self.target, self.secret, self.clock)
        self.assertEqual(lab.ticket(self.req), ticket)
        self.assertEqual(provider.charge(ticket), "unpaid")
        self.assertEqual(lab.reconcile(self.req), "unpaid")
        self.assertEqual(self.count(), 0)

    def test_expiry_and_margin_require_provider_confirmation(self):
        ticket = self.pending_ticket()
        self.time = ticket.expires
        with self.assertRaisesRegex(ValueError, "Expired"):
            self.provider.charge(ticket)
        self.time += 29
        with self.assertRaises(ValueError):
            self.provider.close_expired(ticket)
        self.time += 1
        self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        with self.assertRaises(ValueError):
            self.lab.retry_id()
        self.assertEqual(self.provider.close_expired(ticket), "unpaid")
        self.assertEqual(self.lab.reconcile(self.req), "unpaid")
        self.assertTrue(self.lab.retry_id().startswith("retry-"))
        self.assertEqual(self.count(), 0)

    def test_retention_boundary_never_resends_or_loses_payment(self):
        ticket = self.pending_ticket()
        receipt = self.provider.charge(ticket)
        self.time += 5399
        self.assertEqual(self.provider.charge(ticket), receipt)
        self.time += 1
        with self.assertRaisesRegex(ValueError, "key window"):
            self.provider.charge(ticket)
        self.time = ticket.expires + 30
        self.assertEqual(self.provider.close_expired(ticket), receipt)
        self.assertEqual(self.lab.reconcile(self.req), receipt)
        with self.assertRaises(ValueError):
            self.lab.retry_id()
        self.assertEqual(self.count(), 1)

    def test_expiry_inside_key_window_and_ticket_tampering(self):
        ticket = self.signed(self.key, self.digest, 60)
        for changed in (
            replace(ticket, expires=ticket.expires + 1),
            replace(ticket, key="other"),
            replace(ticket, digest="a" * 64),
            replace(ticket, issued=ticket.issued + 1),
        ):
            with self.assertRaises(ValueError):
                self.provider.charge(changed)
            with self.assertRaises(ValueError):
                self.provider.close_expired(changed)
        self.time += 60
        with self.assertRaisesRegex(ValueError, "Expired"):
            self.provider.charge(ticket)
        self.assertEqual(self.count(), 0)

    def test_duplicate_provider_calls(self):
        barrier = Barrier(16)

        def charge(_):
            barrier.wait(timeout=30)
            return self.provider.charge(self.signed(self.key, self.digest))

        with ThreadPoolExecutor(16) as pool:
            receipts = list(pool.map(charge, range(16)))
        self.assertEqual(len(set(receipts)), 1)
        self.assertEqual(self.count(), 1)
        with self.assertRaises(ValueError):
            self.provider.charge(self.signed(self.key, "0" * 64))
        self.assertEqual(self.provider.finalize_unpaid(self.key, self.digest), receipts[0])

    def test_timeout_after_key_window_requires_manual_review(self):
        ticket = self.pending_ticket()
        self.time += 5400
        with self.assertRaisesRegex(ValueError, "key window"):
            self.provider.charge(ticket)
        self.time += 86400
        with patch.object(self.provider, "lookup", side_effect=TimeoutError):
            self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        with self.assertRaises(ValueError):
            self.lab.retry_id()
        self.assertEqual(self.count(), 0)

    def test_provider_clock_rollback_and_wrong_key(self):
        ticket = self.pending_ticket()
        other = Provider(self.provider.path, secrets.token_bytes(32), self.clock)
        with self.assertRaises(ValueError):
            other.charge(ticket)
        self.time -= 1
        with self.assertRaises(ValueError):
            self.provider.charge(ticket)
        self.assertEqual(self.count(), 0)

    def test_busy_writer_blocks_approval_consumption(self):
        req = self.payment()
        ref = self.approve(req)
        journal = SQLiteAuditJournal(self.root / "audit.db", serialize_appends=True)
        before = journal.read_events()
        with journal._write_slot(), patch("aegis.audit.journal._WAIT_SECONDS", 0.05):
            with patch.object(self.provider, "charge") as debit:
                result = self.run_request(req, ref)
                self.assertNotEqual(result.status.value, "SUCCEEDED")
                debit.assert_not_called()
        self.assertEqual(journal.read_events(), before)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.run_request(req, ref).status.value, "SUCCEEDED")
        self.assertEqual(self.run_request(req, ref).status.value, "BLOCKED")
        self.assertEqual(self.count(), 1)

    def test_audit_lock_blocks_without_debit_then_host_recovers(self):
        req = self.payment()
        ref = self.approve(req)
        with closing(sqlite3.connect(self.root / "audit.db")) as db:
            db.execute("BEGIN IMMEDIATE")
            with patch.object(self.provider, "charge") as debit:
                result = self.run_request(req, ref)
                self.assertNotEqual(result.status.value, "SUCCEEDED")
                debit.assert_not_called()
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.pay(self.order(5000)), "SUCCEEDED")
        self.assertEqual(self.count(), 1)

    def review_host(self, enforced=True):
        return SettlementReview(
            self.lab,
            "payer",
            self.report_key,
            expiry_enforced=enforced,
            verify=self.human.verify,
            reviewer=self.human.verify(self.human),
        )

    def settlement_case(self, control=True):
        self.report_key = secrets.token_bytes(32)
        if control:
            self.assertEqual(self.pay(self.order(100)), "SUCCEEDED")
        ticket = self.pending_ticket()
        self.time = ticket.expires + MARGIN + LAG
        return self.review_host(), ticket

    def report(self):
        return batch(self.provider, "payer", self.report_key, 0, self.time)

    def signed_report(self, report, **changes):
        changed = replace(report, **changes)
        return replace(changed, tag=changed.mac(self.report_key))

    def paid_without_reply(self):
        self.report_key = secrets.token_bytes(32)
        self.assertEqual(self.pay(self.order(100)), "SUCCEEDED")
        ticket = self.pending_ticket()
        paid = self.provider.charge(ticket)
        self.time = ticket.expires + LAG + MARGIN
        report = self.report()
        self.assertEqual(len(report.rows), 2)
        self.assertIsNone(self.lab.local.lookup(self.key, self.digest))
        return self.review_host(), report, paid

    def test_signed_selective_omission_and_substitution(self):
        review, report, paid = self.paid_without_reply()
        target = next(r for r in report.rows if r[0] == self.key)
        control = next(r for r in report.rows if r[0] != self.key)
        substitute = ("new-id", "e" * 64, "paid-" + "f" * 32, *target[3:])
        cases = [
            ((control,), "totals"),
            (((*control[:4], control[4] + target[4]),), "totals"),
            ((control, (*target[:4], target[4] - 1)), "totals"),
            ((control, substitute), "entries"),
            (((*control[:4], target[4]), (*target[:4], control[4])), "entries"),
            ((control, (*target[:2], "paid-" + "e" * 32, *target[3:])), "entries"),
            ((control, (*target[:3], target[3] + 1, target[4])), "entries"),
        ]
        with patch.object(self.provider, "charge") as debit:
            for rows, reason in cases:
                with self.subTest(reason=reason, rows=len(rows)):
                    bad = self.signed_report(report, rows=rows)
                    with self.assertRaisesRegex(ValueError, reason):
                        review._check_credits(bad, {r[0]: r for r in rows})
                    self.assertEqual(review.reconcile(self.req, bad), "uncertain")
                    self.assertIsNone(self.lab.local.lookup(self.key, self.digest))
                    with self.assertRaises(ValueError):
                        self.lab.retry_id()
            self.assertEqual(review.reconcile(self.req, report), paid)
            debit.assert_not_called()
        self.assertEqual(self.count(), 2)

    def test_report_generator_missing_a_paid_row(self):
        review, _, paid = self.paid_without_reply()
        # Simulate a provider export defect while leaving bank records intact.
        with closing(self.provider.connect()) as db, db:
            db.execute("UPDATE settlements SET accepted=accepted+? WHERE id=?", (LAG, self.key))
        incomplete = self.report()
        self.assertEqual(len(incomplete.rows), 1)
        self.assertEqual(review.reconcile(self.req, incomplete), "uncertain")
        with closing(sqlite3.connect(review.bank_uri, uri=True)) as bank:
            self.assertEqual(
                bank.execute("SELECT receipt FROM credits WHERE id=?", (self.key,)).fetchone(),
                (paid,),
            )
        with self.assertRaises(ValueError):
            self.lab.retry_id()

    def test_wrong_or_unavailable_ledger(self):
        review, _ = self.settlement_case()
        report = self.report()
        other = Provider(self.root / "another.db", self.secret, self.clock)
        for uri in (other.bank_uri + "?mode=ro", (self.root / "missing.db").as_uri() + "?mode=ro"):
            with patch.object(review, "bank_uri", uri):
                self.assertEqual(review.reconcile(self.req, report), "uncertain")
        self.assertFalse((self.root / "missing.db").exists())
        with self.assertRaises(ValueError):
            Provider(self.provider.path, self.secret, self.clock, payer="another")
        with self.assertRaises(ValueError):
            self.lab.retry_id()

    def test_credit_failure_rolls_back_debit_and_review(self):
        req = self.payment(amount=13000)
        self.sign_high(req)
        with closing(sqlite3.connect(self.provider.bank_uri + "?mode=rw", uri=True)) as bank:
            bank.execute(
                "CREATE TRIGGER fail_credit BEFORE INSERT ON credits "
                "BEGIN SELECT RAISE(ABORT,'failure'); END"
            )
            self.assertNotEqual(self.pay(req), "SUCCEEDED")
            self.assertEqual(bank.execute("SELECT COUNT(*) FROM credits").fetchone(), (0,))
        self.assertEqual(self.count(), 0)
        with closing(self.provider.connect()) as db:
            self.assertEqual(db.execute("SELECT used FROM countersignatures").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM settlements").fetchone(), (0,))
        restarted = Provider(self.provider.path, self.secret, self.clock)
        self.assertEqual(restarted.ledger_id, self.provider.ledger_id)
        self.assertEqual(self.lab.reconcile(AuthorizationContext.model_validate(req)), "uncertain")

    def test_low_volume_control_requires_approval_and_coverage(self):
        self.report_key = secrets.token_bytes(32)
        ticket = self.pending_ticket()
        self.time += 60
        control_id = self.lab.control_id(self.req)
        self.assertEqual(self.lab.control_id(self.req), control_id)
        self.assertNotEqual(
            self.pay(self.payment(amount=101) | {"request_id": control_id}), "SUCCEEDED"
        )
        req = self.payment(amount=100) | {"request_id": control_id}
        ref = self.approve(req)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.run_request(req, ref).status.value, "SUCCEEDED")
        self.assertEqual(self.run_request(req, ref).status.value, "BLOCKED")
        self.time = ticket.expires + MARGIN + LAG
        review = self.review_host()
        self.assertEqual(review.reconcile(self.req, self.report()), "uncertain")
        self.time += 60
        self.assertEqual(review.reconcile(self.req, self.report()), "unpaid")
        self.assertEqual(self.count(), 1)
        with self.assertRaises(ValueError):
            self.lab.control_id(self.req)

    def test_low_volume_control_frozen_or_missing(self):
        self.report_key = secrets.token_bytes(32)
        ticket = self.pending_ticket()
        control_id = self.lab.control_id(self.req)
        self.freeze()
        req = self.payment(amount=100) | {"request_id": control_id}
        self.assertNotEqual(self.pay(req), "SUCCEEDED")
        self.time = ticket.expires + MARGIN + LAG
        self.assertEqual(self.review_host().reconcile(self.req, self.report()), "uncertain")
        self.assertEqual(self.count(), 0)

    def test_concurrent_conflicting_reports_after_restart(self):
        _, report, paid = self.paid_without_reply()
        omitted = self.signed_report(report, rows=tuple(r for r in report.rows if r[0] != self.key))
        self.provider = Provider(self.provider.path, self.secret, self.clock)
        self.lab = Payments(self.root, self.provider, self.target, self.secret, self.clock)
        review = self.review_host()
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda r: review.reconcile(self.req, r), [omitted, report] * 8))
        self.assertEqual(results, ["uncertain", paid] * 8)
        with closing(self.lab.local.connect()) as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM settlement_evidence").fetchone(), (1,)
            )
        with self.assertRaises(ValueError):
            self.lab.retry_id()
        self.assertEqual(self.count(), 2)

    def test_report_unpaid_requires_fresh_approval(self):
        review, ticket = self.settlement_case()
        with patch.object(self.provider, "charge") as charge:
            self.assertEqual(review.reconcile(self.req, self.report()), "unpaid")
            retry = self.payment() | {"request_id": self.lab.retry_id()}
            self.run_request(retry, "AI approved")
            ref = self.approve(retry)
            charge.assert_not_called()
        with self.assertRaises(ValueError):
            self.provider.charge(ticket)
        self.assertEqual(self.run_request(retry, ref).status.value, "SUCCEEDED")
        self.assertEqual(self.run_request(retry, ref).status.value, "BLOCKED")
        self.assertEqual(self.count(), 2)

    def test_late_batch_resolves_paid_without_resend(self):
        self.report_key = secrets.token_bytes(32)
        self.assertEqual(self.pay(self.order(100)), "SUCCEEDED")
        ticket = self.pending_ticket()
        self.time = ticket.issued + 5399
        paid = self.provider.charge(ticket)
        self.time = ticket.issued + LAG
        early = self.report()
        self.assertEqual(len(early.rows), 1)
        review = self.review_host()
        self.time = ticket.expires + MARGIN + LAG
        self.assertEqual(review.reconcile(self.req, early), "uncertain")
        with patch.object(self.provider, "charge") as charge:
            self.assertEqual(review.reconcile(self.req, self.report()), paid)
            self.assertEqual(self.lab.reconcile(self.req), paid)
            charge.assert_not_called()
        self.assertEqual(self.count(), 2)
        with self.assertRaises(ValueError):
            self.lab.retry_id()

    def test_report_incomplete_or_unauthenticated(self):
        review, ticket = self.settlement_case()
        valid = self.report()
        control = valid.rows[0]
        for case in [
            dict(final=False),
            dict(has_ids=False),
            dict(payer="other"),
            dict(start=ticket.issued + 1),
            dict(through=self.time - 1),
            dict(generated=self.time + 1),
            dict(rows=()),
            dict(rows=(control, control)),
            dict(rows=(("", *control[1:]),)),
            dict(rows=((control[0], "0" * 64, *control[2:]),)),
            dict(rows=((*control[:3], ticket.issued, 100),)),
            dict(rows=(control, (ticket.key, "a" * 64, "paid-" + "a" * 32, control[3], 12500))),
        ]:
            with self.subTest(fields=list(case)):
                self.assertEqual(
                    review.reconcile(self.req, self.signed_report(valid, **case)), "uncertain"
                )
        for invalid in (replace(valid, tag=b"fake"), replace(valid, start=1), "paid", None):
            self.assertEqual(review.reconcile(self.req, invalid), "uncertain")
        changed = AuthorizationContext.model_validate(self.payment(amount=9))
        self.assertEqual(review.reconcile(changed, valid), "uncertain")
        self.assertIsNone(self.lab.local.lookup(self.key, self.digest))
        with self.assertRaises(ValueError):
            self.lab.retry_id()

    def test_no_control_or_empty_batch_never_proves_absence(self):
        review, ticket = self.settlement_case(control=False)
        report = self.report()
        unknown = ("unrelated", "a" * 64, "paid-" + "a" * 32, ticket.issued + LAG, 100)
        for sample in (report, self.signed_report(report, rows=(unknown,))):
            self.assertEqual(review.reconcile(self.req, sample), "uncertain")
        self.assertEqual(self.count(), 0)

    def test_no_expiry_named_risk_acceptance_is_not_payment_evidence(self):
        self.settlement_case()
        review = self.review_host(False)
        self.assertEqual(review.reconcile(self.req, self.report()), "uncertain")
        for actor in (self.agent, "reviewer", self.human.verify(self.human), None):
            self.assertFalse(review.accept_risk(self.req, actor))
        self.assertTrue(review.accept_risk(self.req, self.human))
        self.assertFalse(review.accept_risk(self.req, self.human))
        with closing(self.lab.local.connect()) as db:
            self.assertEqual(
                db.execute("SELECT kind,evidence FROM settlement_evidence").fetchall(),
                [("risk_accepted_by", "reviewer")],
            )
        self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        with self.assertRaises(ValueError):
            self.lab.retry_id()
        self.assertNotEqual(self.pay(self.order(12500)), "SUCCEEDED")
        self.assertEqual(self.count(), 1)

    def test_reassigned_id_or_missing_second_control(self):
        self.report_key = secrets.token_bytes(32)
        for _ in range(2):
            self.assertEqual(self.pay(self.order(100)), "SUCCEEDED")
        ticket = self.pending_ticket()
        self.time = ticket.expires + LAG + MARGIN
        review = self.review_host()
        report = self.report()
        self.assertEqual(len(report.rows), 2)
        wrong = ("wrong", ticket.digest, "paid-" + "c" * 32, ticket.issued + LAG, 12500)
        for rows in (report.rows[:1], (*report.rows, wrong)):
            bad = self.signed_report(report, rows=rows)
            self.assertEqual(review.reconcile(self.req, bad), "uncertain")
        self.assertIsNone(self.lab.local.lookup(self.key, self.digest))

    def test_report_replay_after_restart(self):
        review, _ = self.settlement_case()
        report = self.report()
        self.assertEqual(review.reconcile(self.req, report), "unpaid")
        first = self.lab.retry_id()
        self.lab = Payments(self.root, self.provider, self.target, self.secret, self.clock)
        restarted = self.review_host()
        self.assertEqual(restarted.reconcile(self.req, report), "unpaid")
        self.assertEqual(self.lab.retry_id(), first)
        self.assertFalse(restarted.accept_risk(self.req, self.human))
        self.assertEqual(self.count(), 1)

    def test_report_cannot_overwrite_known_paid(self):
        self.report_key = secrets.token_bytes(32)
        self.assertEqual(self.pay(self.order(100)), "SUCCEEDED")
        self.assertEqual(self.pay(self.payment()), "SUCCEEDED")
        paid = self.lab.reconcile(self.req)
        self.time += 7200 + MARGIN + LAG
        report = self.report()
        omitted = tuple(row for row in report.rows if row[0] != self.key)
        self.assertEqual(
            self.review_host().reconcile(self.req, self.signed_report(report, rows=omitted)),
            "uncertain",
        )
        self.assertEqual(self.lab.reconcile(self.req), paid)
        with self.assertRaises(ValueError):
            self.lab.retry_id()

    def test_risk_write_failure_and_untrusted_reviewer(self):
        self.settlement_case()
        review = self.review_host(False)
        with patch.object(
            review,
            "verify",
            return_value=ApproverIdentity(approver_id="unauthorized", scope="demo"),
        ):
            self.assertFalse(review.accept_risk(self.req, self.human))
        with closing(self.lab.local.connect()) as db:
            db.execute(
                "CREATE TRIGGER fail_risk BEFORE INSERT ON settlement_evidence "
                "BEGIN SELECT RAISE(ABORT,'failure'); END"
            )
            self.assertFalse(review.accept_risk(self.req, self.human))
            self.assertEqual(
                db.execute("SELECT count(*) FROM settlement_evidence").fetchone(), (0,)
            )
        self.assertEqual(self.lab.reconcile(self.req), "uncertain")

    def test_report_atomic_failure_and_concurrent_replay(self):
        review, _ = self.settlement_case()
        report = self.report()
        with closing(self.lab.local.connect()) as db:
            db.execute(
                "CREATE TRIGGER fail_decision BEFORE INSERT ON decisions "
                "BEGIN SELECT RAISE(ABORT,'failure'); END"
            )
            self.assertEqual(review.reconcile(self.req, report), "uncertain")
            self.assertEqual(
                db.execute("SELECT count(*) FROM settlement_evidence").fetchone(), (0,)
            )
            db.execute("DROP TRIGGER fail_decision")

        def reconcile(_):
            self.assertEqual(review.reconcile(self.req, report), "unpaid")
            return self.lab.retry_id()

        with ThreadPoolExecutor(8) as pool:
            ids = list(pool.map(reconcile, range(16)))
        self.assertEqual(len(set(ids)), 1)
        with closing(self.lab.local.connect()) as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM settlement_evidence").fetchone(), (1,)
            )
        self.assertEqual(self.count(), 1)

    def sign_high(self, req):
        self.controls.countersign(AuthorizationContext.model_validate(req), self.checker)

    def freeze(self):
        self.controls.set_frozen(True, self.provider.epoch(), self.responder)

    def resume(self):
        self.controls.set_frozen(False, self.provider.epoch(), self.recovery)

    def test_dual_review_roles_binding_and_replay(self):
        req = self.payment(amount=13000)
        with patch.object(self.provider, "charge") as debit:
            for auth in (
                self.human,
                self.agent,
                self.responder,
                "checker",
                self.verify_operator(self.checker),
            ):
                with self.assertRaises(PermissionError):
                    self.controls.countersign(AuthorizationContext.model_validate(req), auth)
            self.assertNotEqual(self.pay(req), "SUCCEEDED")
            self.sign_high(req)
            with self.assertRaises(sqlite3.IntegrityError):
                self.sign_high(req)
            self.run_request(req, "approved")
            self.assertNotEqual(self.pay(self.payment(amount=13001)), "SUCCEEDED")
            self.assertNotEqual(self.pay(self.order(13000)), "SUCCEEDED")
            debit.assert_not_called()
        ref = self.approve(req)
        self.assertEqual(self.run_request(req, ref).status.value, "SUCCEEDED")
        self.assertEqual(self.run_request(req, ref).status.value, "BLOCKED")
        ticket = self.lab.ticket(AuthorizationContext.model_validate(req))
        with self.assertRaises(ValueError):
            self.provider.charge(replace(ticket, amount=1))
        self.assertTrue(self.provider.charge(ticket).startswith("paid-"))
        self.assertEqual(self.count(), 1)
        with closing(self.provider.connect()) as db:
            self.assertEqual(
                db.execute("SELECT action FROM control_events ORDER BY rowid").fetchall(),
                [("review",), ("consumed",)],
            )

    def test_threshold_and_expired_review(self):
        high = self.payment(amount=13000)
        self.sign_high(high)
        self.time += 300
        self.assertNotEqual(self.pay(high), "SUCCEEDED")
        self.assertEqual(self.pay(self.order(12999)), "SUCCEEDED")
        self.assertEqual(self.count(), 1)

    def test_freeze_blocks_and_resume_invalidates_approvals(self):
        req = self.payment(amount=13000)
        self.sign_high(req)
        ref = self.approve(req)
        before = self.provider.epoch()
        self.freeze()
        frozen = self.provider.epoch()
        with patch.object(self.provider, "charge") as debit:
            self.assertNotEqual(self.pay(self.order(100)), "SUCCEEDED")
            with self.assertRaises(ValueError):
                self.sign_high(self.order(13000))
            self.resume()
            with self.assertRaises(ValueError):
                self.controls.set_frozen(True, before, self.responder)
            self.assertNotEqual(self.run_request(req, ref).status.value, "SUCCEEDED")
            fresh = self.payment(amount=13000)
            self.assertNotEqual(self.pay(fresh), "SUCCEEDED")
            debit.assert_not_called()
        self.sign_high(fresh)
        self.assertEqual(self.pay(fresh), "SUCCEEDED")
        self.freeze()
        with self.assertRaises(ValueError):
            self.controls.set_frozen(False, frozen, self.recovery)
        self.assertTrue(
            self.lab.reconcile(AuthorizationContext.model_validate(fresh)).startswith("paid-")
        )
        self.assertEqual(self.count(), 1)

    def test_delayed_debit_frozen_after_restart_and_resume(self):
        ticket = self.pending_ticket()
        self.freeze()
        restarted = Provider(self.provider.path, self.secret, self.clock)
        with self.assertRaises(ValueError):
            restarted.charge(ticket)
        self.resume()
        with self.assertRaises(ValueError):
            restarted.charge(ticket)
        self.assertEqual(self.lab.reconcile(self.req), "uncertain")
        self.assertEqual(self.count(), 0)
        self.assertEqual(restarted.finalize_unpaid(ticket.key, ticket.digest), "unpaid")
        self.assertEqual(self.lab.reconcile(self.req), "unpaid")

    def test_frozen_operator_permissions_and_atomic_audit(self):
        for actor in (self.human, self.recovery, self.agent, "responder", self.checker):
            with self.assertRaises(PermissionError):
                self.controls.set_frozen(True, self.provider.epoch(), actor)
        self.freeze()
        frozen = self.provider.epoch()
        with self.assertRaises(PermissionError):
            self.controls.set_frozen(False, frozen, self.responder)
        with closing(self.provider.connect()) as db:
            db.execute(
                "CREATE TRIGGER unavailable BEFORE INSERT ON control_events "
                "BEGIN SELECT RAISE(ABORT,'failure'); END"
            )
            with self.assertRaises(sqlite3.IntegrityError):
                self.resume()
        self.assertEqual(self.provider.epoch(), frozen)
        self.assertNotEqual(self.pay(self.order(100)), "SUCCEEDED")
        self.assertEqual(self.count(), 0)

    def test_failed_consumption_audit_rolls_back_debit(self):
        req = self.payment(amount=13000)
        self.sign_high(req)
        with closing(self.provider.connect()) as db:
            db.execute(
                "CREATE TRIGGER unavailable BEFORE INSERT ON control_events "
                "BEGIN SELECT RAISE(ABORT,'failure'); END"
            )
            self.assertNotEqual(self.pay(req), "SUCCEEDED")
            self.assertEqual(db.execute("SELECT used FROM countersignatures").fetchone(), (0,))
        self.assertEqual(self.count(), 0)

    def test_parallel_high_value_deliveries_consume_once(self):
        req = self.payment(amount=13000)
        self.sign_high(req)
        with patch.object(self.provider, "charge", side_effect=TimeoutError):
            self.pay(req)
        ticket = self.lab.ticket(AuthorizationContext.model_validate(req))
        with ThreadPoolExecutor(8) as pool:
            receipts = list(pool.map(self.provider.charge, [ticket] * 16))
        self.assertEqual(len(set(receipts)), 1)
        self.assertEqual(self.count(), 1)
        with closing(self.provider.connect()) as db:
            self.assertEqual(
                db.execute(
                    "SELECT count(*) FROM control_events WHERE action='consumed'"
                ).fetchone(),
                (1,),
            )

    def test_freeze_races_debit_in_provider_commit_order(self):
        # Record actual SQLite ordering independently of thread completion order.
        with closing(self.provider.connect()) as db, ThreadPoolExecutor(2) as pool:
            db.executescript("""
                CREATE TABLE ordering (action TEXT);
                CREATE TRIGGER watch_freeze AFTER UPDATE ON control WHEN new.frozen=1
                    BEGIN INSERT INTO ordering VALUES ('freeze'); END;
                CREATE TRIGGER watch_charge AFTER INSERT ON decisions
                    BEGIN INSERT INTO ordering VALUES ('debit'); END;
            """)
            for i in range(30):
                before = db.execute("SELECT count(*) FROM ordering").fetchone()[0]
                ticket = self.signed(f"race-{i}", self.digest)
                barrier = Barrier(2)

                def debit(barrier, ticket):
                    barrier.wait(timeout=15)
                    try:
                        return self.provider.charge(ticket)
                    except ValueError as exc:
                        self.assertIn("Frozen", str(exc))
                        return None

                future = pool.submit(debit, barrier, ticket)
                barrier.wait(timeout=15)
                self.freeze()
                receipt = future.result()
                events = db.execute(
                    "SELECT action FROM ordering WHERE rowid>? ORDER BY rowid", (before,)
                ).fetchall()
                self.assertEqual(events, [("debit",), ("freeze",)] if receipt else [("freeze",)])
                self.assertEqual(self.provider.lookup(ticket.key, ticket.digest), receipt)
                self.resume()
                if receipt is None:
                    with self.assertRaises(ValueError):
                        self.provider.charge(ticket)

    def test_settlement_race(self):
        with ThreadPoolExecutor(2) as pool:
            for i in range(30):
                key = f"race-{i}"
                a = pool.submit(self.provider.charge, self.signed(key, self.digest))
                b = pool.submit(self.provider.finalize_unpaid, key, self.digest)
                self.assertEqual(a.result(), b.result())
                self.assertEqual(self.provider.lookup(key, self.digest), a.result())
