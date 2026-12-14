"""Real Ed25519 provider fixture. Keys are ephemeral and never leave the Node process."""

import json
import multiprocessing
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from aegis.approval.binding import policy_digest
from aegis.errors import ToolOutcomeUnknown
from aegis.models import AuthorizationContext
from aegis.receipts import ReceiptCode as Code
from aegis.signed_delivery import (
    Delivery,
    PermitIssuer,
    RecoveryState,
    SignedConnector,
    SignedInbox,
    Target,
)
from examples.export_pilot import Pilot, operation

_PROVIDER = """
const c = require('node:crypto');
const keys = new Map();
const buf = s => Buffer.from(s,'hex');
require('node:readline').createInterface({input:process.stdin}).on('line', line => {
 const [op,k,m,s] = JSON.parse(line);
 if (op === 'new') {
   const pair = c.generateKeyPairSync('ed25519');
   const id = Buffer.from(pair.publicKey.export({format:'jwk'}).x,'base64url').toString('hex');
   keys.set(id,pair.privateKey);
   console.log(id);
 } else if (op === 'sign') {
   console.log(c.sign(null,buf(m),keys.get(k)).toString('hex'));
 } else {
   const key = c.createPublicKey({format:'jwk',key:{
     kty:'OKP',crv:'Ed25519',x:buf(k).toString('base64url')}});
   console.log(c.verify(null,buf(m),key,buf(s)) ? '01':'00');
 }
});
"""


@unittest.skipUnless(shutil.which("node"), "Node.js required for real Ed25519 provider tests")
class SignedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = threading.Lock()
        cls.proc = subprocess.Popen(
            ["node", "-e", _PROVIDER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        cls.addClassCleanup(cls.proc.communicate, timeout=10)

    @classmethod
    def call(cls, op, *args):
        with cls.lock:
            cls.proc.stdin.write(json.dumps([op, *(x.hex() for x in args)]) + "\n")
            cls.proc.stdin.flush()
            line = cls.proc.stdout.readline()
            if not line:
                raise RuntimeError("Provider unavailable")
            return bytes.fromhex(line)

    def verify(self, k, m, s):
        return self.call("verify", k, m, s) == b"\x01"

    def signer(self, k):
        return lambda m: self.call("sign", k, m)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "signed.db"
        self.a, self.b, self.r, self.other = [self.call("new") for _ in range(4)]
        self.target = Target("inbox", "pilot", "a" * 64)
        self.req = AuthorizationContext.model_validate(operation())
        self.box = self.open()
        self.issuer = PermitIssuer(self.target, self.a, self.signer(self.a))
        self.proof = self.issuer.issue(self.req)

    def open(self):
        return SignedInbox(
            self.path,
            self.target,
            frozenset([self.a, self.b]),
            self.r,
            self.signer(self.r),
            self.verify,
        )

    def count(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT count(*) FROM signed_deliveries").fetchone()[0]

    def test_forgery_and_binding(self):
        p = self.proof
        for item in [
            None,
            "APPROVE",
            False,
            replace(p, public_key=self.b),
            replace(p, nonce=b"x" * 32),
            replace(p, issued=p.issued + 1),
            replace(p, signature=b"x" * 64),
            replace(p, signature=b""),
            replace(p, public_key=self.other),
        ]:
            self.assertEqual(self.box.accept(self.req, item).code, Code.REFUSED)
        for field in [
            "request_id",
            "tool",
            "tool_revision",
            "action",
            "audience",
            "agent",
            "resource",
            "arguments",
        ]:
            raw = operation()
            if field in ("agent", "resource", "arguments"):
                raw[field][
                    {"agent": "agent_id", "resource": "identifier", "arguments": "recipient"}[field]
                ] = "other"
            else:
                raw[field] = "other"
            req = AuthorizationContext.model_validate(raw)
            self.assertEqual(self.box.accept(req, p).code, Code.REFUSED)
        for t in [
            replace(self.target, receiver="elsewhere"),
            replace(self.target, policy_digest="b" * 64),
        ]:
            bad = PermitIssuer(t, self.a, self.signer(self.a)).issue(self.req)
            self.assertEqual(self.box.accept(self.req, bad).code, Code.REFUSED)
        self.assertEqual(self.count(), 0)

    def test_rotation_revocation_and_time(self):
        for delta in (-1, 30):
            with patch("aegis.signed_delivery.time.time", return_value=self.proof.issued + delta):
                self.assertEqual(self.box.accept(self.req, self.proof).code, Code.REFUSED)
        self.open().revoke(self.a)
        for box in (self.box, self.open()):
            self.assertEqual(box.accept(self.req, self.proof).code, Code.REFUSED)
        self.assertEqual(self.count(), 0)
        new = PermitIssuer(self.target, self.b, self.signer(self.b))
        self.assertEqual(self.box.accept(self.req, new.issue(self.req)).code, Code.CONFIRMED)
        rotated = SignedInbox(
            self.path,
            self.target,
            frozenset([self.b]),
            self.other,
            self.signer(self.other),
            self.verify,
            frozenset([self.r]),
        )
        self.assertEqual(rotated.recover(self.req).code, Code.ALREADY_CONFIRMED)

    def test_race_fresh_permits_and_replay(self):
        proofs = [self.proof] * 16 + [self.issuer.issue(self.req) for _ in range(16)]
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda p: self.open().accept(self.req, p), proofs))
        self.assertEqual(sum(r.code == Code.CONFIRMED for r in results), 1)
        self.assertEqual(sum(r.code == Code.ALREADY_CONFIRMED for r in results), 31)
        self.assertEqual(len({r.receipt for r in results}), 1)
        changed = AuthorizationContext.model_validate(operation("ticket-a2"))
        self.assertEqual(self.box.accept(changed, self.issuer.issue(changed)).code, Code.CONFLICT)
        self.assertEqual(self.box.recover(changed).code, Code.CONFLICT)
        self.assertEqual(self.count(), 1)

    def test_independent_receipt(self):
        receipt = self.box.accept(self.req, self.proof).receipt
        trusted = frozenset([self.r])
        self.assertTrue(receipt.verifies(self.target, self.req, trusted, self.verify))
        for bad in [
            replace(receipt, reference="f" * 64),
            replace(receipt, signature=b"x" * 64),
            replace(receipt, public_key=self.other),
        ]:
            self.assertFalse(bad.verifies(self.target, self.req, trusted, self.verify))
            connector = SignedConnector(
                self.issuer, lambda *_, bad=bad: Delivery(Code.CONFIRMED, bad), trusted, self.verify
            )
            with self.assertRaises(ToolOutcomeUnknown):
                connector(self.req)
        self.assertFalse(
            receipt.verifies(self.target, self.req, frozenset([self.other]), self.verify)
        )
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE signed_deliveries SET sig=zeroblob(64)")
        with self.assertRaises(ValueError):
            self.open().recover(self.req)

    def test_storage_and_signature_failures(self):
        with self.assertRaises(ValueError):
            SignedInbox(
                self.path,
                self.target,
                frozenset([self.a]),
                self.a,
                self.signer(self.a),
                self.verify,
            )
        bad = SignedInbox(
            self.path, self.target, frozenset([self.a]), self.r, self.signer(self.b), self.verify
        )
        with self.assertRaises(ValueError):
            bad.accept(self.req, self.proof)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                "CREATE TRIGGER stop BEFORE INSERT ON signed_deliveries "
                "BEGIN SELECT RAISE(ABORT,'offline'); END"
            )
        with self.assertRaises(sqlite3.Error):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)

    def test_unsigned_response_and_verifier_error(self):
        for code in (Code.CONFIRMED, Code.REFUSED, Code.CONFLICT):
            connector = SignedConnector(
                self.issuer, lambda *_, code=code: Delivery(code), frozenset([self.r]), self.verify
            )
            with self.assertRaises(ToolOutcomeUnknown):
                connector(self.req)
        for verify in (lambda *_: None, lambda *_: 1):
            box = SignedInbox(
                self.path, self.target, frozenset([self.a]), self.r, self.signer(self.r), verify
            )
            self.assertEqual(box.accept(self.req, self.proof).code, Code.REFUSED)
        self.assertEqual(self.count(), 0)

    def test_approved_end_to_end(self):
        from aegis import load_policy

        policy = load_policy(Path("examples/policies/export.yaml").read_bytes())
        self.target = replace(self.target, policy_digest=policy_digest(policy))
        box = self.open()
        issuer = PermitIssuer(self.target, self.a, self.signer(self.a))
        connector = SignedConnector(issuer, box.accept, frozenset([self.r]), self.verify)
        host = Pilot(self.root, connector=connector)
        raw = operation()
        ref = host.submit(raw).approval_reference
        auth = host.human.evidence
        review = host.authority.review(ref, authentication=auth)
        host.authority.approve(ref, authentication=auth, expected_binding=review.binding)
        changed = operation()
        changed["arguments"]["recipient"] = "backup@example.invalid"
        self.assertEqual(host.submit(changed, ref).status.value, "BLOCKED")
        self.assertEqual(self.count(), 0)
        result = host.submit(raw, ref)
        self.assertEqual(result.status.value, "SUCCEEDED")
        self.assertTrue(result.approval_used)
        self.assertEqual(result.receipt_code, Code.CONFIRMED)
        self.assertIsNotNone(result.receipt_ref)
        self.assertEqual(box.recover(review.request).code, Code.ALREADY_CONFIRMED)
        self.assertEqual(self.count(), 1)

    def test_guarded_lost_ack_and_recovery(self):
        from aegis import load_policy

        policy = load_policy(Path("examples/policies/export.yaml").read_bytes())
        self.target = replace(self.target, policy_digest=policy_digest(policy))
        box = self.open()
        issuer = PermitIssuer(self.target, self.a, self.signer(self.a))
        sent = []

        def lose(req, permit):
            sent.append(req)
            box.accept(req, permit)
            raise TimeoutError

        connector = SignedConnector(issuer, lose, frozenset([self.r]), self.verify)
        host = Pilot(self.root, connector=connector)
        raw = operation()
        ref = host.submit(raw).approval_reference
        self.assertEqual(sent, [])
        auth = host.human.evidence
        review = host.authority.review(ref, authentication=auth)
        host.authority.approve(ref, authentication=auth, expected_binding=review.binding)
        self.assertEqual(host.submit(raw, ref).status.value, "OUTCOME_UNCERTAIN")
        self.assertEqual(host.submit(raw, ref).status.value, "BLOCKED")
        self.assertEqual(len(sent), 1)
        with patch("aegis.signed_delivery.time.time", return_value=self.proof.issued + 60):
            recovered = self.open().recover(sent[0])
        self.assertEqual(recovered.code, Code.ALREADY_CONFIRMED)
        self.assertTrue(
            recovered.receipt.verifies(self.target, sent[0], frozenset([self.r]), self.verify)
        )
        self.assertEqual(self.count(), 1)

    def test_lost_ack_two_concurrent_retries_and_changed_body(self):
        from aegis import load_policy

        policy = load_policy(Path("examples/policies/export.yaml").read_bytes())
        self.target = replace(self.target, policy_digest=policy_digest(policy))
        box = self.open()
        issuer = PermitIssuer(self.target, self.a, self.signer(self.a))
        captured = []

        def lose_reply(req, permit):
            captured.append((req, permit, box.accept(req, permit)))
            raise TimeoutError

        connector = SignedConnector(issuer, lose_reply, frozenset([self.r]), self.verify)
        host = Pilot(self.root, connector=connector)
        raw = operation()
        ref = host.submit(raw).approval_reference
        auth = host.human.evidence
        review = host.authority.review(ref, authentication=auth)
        host.authority.approve(ref, authentication=auth, expected_binding=review.binding)
        self.assertEqual(host.submit(raw, ref).status.value, "OUTCOME_UNCERTAIN")
        self.assertEqual(host.submit(raw, ref).status.value, "BLOCKED")
        self.assertEqual(len(captured), 1)
        request, permit, original = captured[0]
        self.assertEqual(original.code, Code.CONFIRMED)
        self.assertEqual(self.count(), 1)
        altered = request.model_dump(mode="json")
        altered["arguments"]["recipient"] = "backup@example.invalid"
        changed = AuthorizationContext.model_validate(altered)
        barrier = threading.Barrier(3, timeout=10)

        def retry(req):
            worker = self.open()
            barrier.wait()
            return worker.accept(req, permit)

        with ThreadPoolExecutor(3) as pool:
            first, second, bad = pool.map(retry, [request, request, changed])
        self.assertEqual(first, Delivery(Code.ALREADY_CONFIRMED, original.receipt))
        self.assertEqual(second, first)
        self.assertEqual(bad, Delivery(Code.REFUSED))
        reopened = self.open()
        self.assertEqual(reopened.probe(changed), Delivery(Code.CONFLICT))
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute("SELECT op,body FROM signed_deliveries").fetchall()
        self.assertEqual(rows, [self.target.snapshot(review.request)[:2]])
        reopened.revoke(self.a)
        with (
            patch.object(issuer, "issue", side_effect=AssertionError),
            patch("aegis.signed_delivery.time.time", return_value=permit.issued + 600),
        ):
            result = connector.reconcile(review.request, reopened.probe)
            self.assertEqual(result.provider_reference, original.receipt.reference)
            self.assertEqual(result.code, Code.ALREADY_CONFIRMED)
            with self.assertRaises(ToolOutcomeUnknown):
                connector.reconcile(changed, lambda _: first)
        self.assertEqual(len(captured), 1)
        self.assertEqual(self.count(), 1)

    def test_reconciliation_never_resends_when_lookup_fails_or_key_is_untrusted(self):
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)
        with (
            patch.object(PermitIssuer, "issue") as issue,
            patch.object(SignedInbox, "accept") as send,
        ):
            trusted = SignedConnector(self.issuer, send, frozenset([self.r]), self.verify)
            rotated = SignedConnector(self.issuer, send, frozenset([self.other]), self.verify)
            with patch.object(SignedInbox, "probe", side_effect=sqlite3.OperationalError):
                with self.assertRaises(ToolOutcomeUnknown):
                    trusted.reconcile(self.req, self.box.probe)
            with self.assertRaises(ToolOutcomeUnknown):
                rotated.reconcile(self.req, self.box.probe)
            recovered = trusted.reconcile(self.req, self.box.probe)
            self.assertEqual(recovered.code, Code.ALREADY_CONFIRMED)
            issue.assert_not_called()
            send.assert_not_called()
        self.assertEqual(self.count(), 1)

    def test_probe_during_write_never_authorizes_retry(self):
        entered, release = threading.Event(), threading.Event()

        def slow_sign(message):
            entered.set()
            if not release.wait(10):
                raise TimeoutError
            return self.signer(self.r)(message)

        worker = SignedInbox(
            self.path, self.target, frozenset([self.a]), self.r, slow_sign, self.verify
        )
        connector = SignedConnector(self.issuer, self.box.accept, frozenset([self.r]), self.verify)
        self.assertEqual(self.box.probe(self.req), RecoveryState.NOT_FOUND)
        with self.assertRaises(ToolOutcomeUnknown):
            connector.reconcile(self.req, self.box.probe)
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(worker.accept, self.req, self.proof)
            try:
                self.assertTrue(entered.wait(10))
                self.assertEqual(self.box.probe(self.req), RecoveryState.IN_PROGRESS)
                other = self.req.model_copy(update={"request_id": "other"})
                self.assertEqual(self.box.probe(other), RecoveryState.BUSY)
                changed = AuthorizationContext.model_validate(operation("ticket-a2"))
                self.assertEqual(self.box.probe(changed), Delivery(Code.CONFLICT))
                with self.assertRaises(ToolOutcomeUnknown):
                    connector.reconcile(self.req, self.box.probe)
            finally:
                release.set()
            committed = future.result()
        recovered = connector.reconcile(self.req, self.box.probe)
        self.assertEqual(recovered.provider_reference, committed.receipt.reference)
        self.assertEqual(self.count(), 1)

    def test_failed_signing_releases_status_even_during_later_contention(self):
        def fail(message):
            self.assertEqual(self.box.probe(self.req), RecoveryState.IN_PROGRESS)
            raise RuntimeError("signer offline")

        worker = SignedInbox(self.path, self.target, frozenset([self.a]), self.r, fail, self.verify)
        with self.assertRaisesRegex(RuntimeError, "signer offline"):
            worker.accept(self.req, self.proof)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertEqual(self.box.probe(self.req), RecoveryState.BUSY)
        self.assertEqual(self.box.probe(self.req), RecoveryState.NOT_FOUND)
        self.assertEqual(self.count(), 0)

    def run_crash_writer(self, phase):
        # Exit the synthetic writer immediately before commit or before acknowledgement.
        script = """
import os, sys, sqlite3
from pathlib import Path
from tests.unit.test_signed_delivery import SignedTests
case = SignedTests()
case.setUpClass()
case.root = Path(sys.argv[1]).parent
case.path = Path(sys.argv[1])
case.a,case.b,case.r = [case.call('new') for _ in range(3)]
from aegis.signed_delivery import PermitIssuer, Target
from aegis.models import AuthorizationContext
from examples.export_pilot import operation
case.target = Target('inbox','pilot','a'*64)
box = case.open()
req = AuthorizationContext.model_validate(operation())
permit = PermitIssuer(case.target,case.a,case.signer(case.a)).issue(req)
if sys.argv[2] == 'after':
    # Pin the fixture public key before delivery. No receipt crosses this pipe.
    print(case.r.hex(), flush=True)
    from aegis.receipts import ReceiptCode
    if box.accept(req, permit).code is ReceiptCode.CONFIRMED:
        os._exit(74)
    sys.exit(1)
connect = box._connect
def crash_connection():
    db = connect()
    def trace(sql):
        if sql == 'COMMIT' and db.total_changes == 1:
            os._exit(73)
    db.set_trace_callback(trace)
    return db
box._connect = crash_connection
box.accept(req,permit)
"""
        return subprocess.run(
            [sys.executable, "-c", script, str(self.path), phase],
            stdout=subprocess.PIPE,
            text=True,
            timeout=20,
        )

    def test_process_exit_after_commit_recovers_without_resending(self):
        child = self.run_crash_writer("after")
        self.assertEqual(child.returncode, 74)
        receiver_key = bytes.fromhex(child.stdout.strip())
        reopened = SignedInbox(
            self.path,
            self.target,
            frozenset([self.a]),
            self.r,
            self.signer(self.r),
            self.verify,
            previous_receipt_keys=frozenset([receiver_key]),
        )
        with patch.object(PermitIssuer, "issue") as issue, patch.object(reopened, "accept") as send:
            wrong = SignedConnector(self.issuer, send, frozenset([self.r]), self.verify)
            with self.assertRaises(ToolOutcomeUnknown):
                wrong.reconcile(self.req, reopened.probe)
            connector = SignedConnector(self.issuer, send, frozenset([receiver_key]), self.verify)
            with self.assertRaises(ToolOutcomeUnknown):
                connector.reconcile(self.req, self.box.probe)
            recovered = connector.reconcile(self.req, reopened.probe)
            self.assertEqual(recovered.code, Code.ALREADY_CONFIRMED)
            self.assertEqual(connector.reconcile(self.req, reopened.probe), recovered)
            issue.assert_not_called()
            send.assert_not_called()
        self.assertEqual(self.count(), 1)

    def test_three_processes_reconcile_one_commit(self):
        committed = self.box.accept(self.req, self.proof)
        self.assertEqual(committed.code, Code.CONFIRMED)
        ctx = multiprocessing.get_context("spawn")
        barrier = ctx.Barrier(3, timeout=30)
        args = (self.path, self.a, self.r, committed.receipt.reference, barrier)
        workers = [ctx.Process(target=_recover_once, args=args) for _ in range(3)]
        try:
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(50)
                self.assertEqual(worker.exitcode, 0)
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.terminate()
                    worker.join()
        self.assertEqual(self.count(), 1)

    def test_process_exit_before_commit_rolls_back_effect_and_receipt(self):
        child = self.run_crash_writer("before")
        self.assertEqual(child.returncode, 73)
        reopened = self.open()
        self.assertEqual(reopened.probe(self.req), RecoveryState.NOT_FOUND)
        self.assertEqual(self.count(), 0)
        self.assertEqual(reopened.accept(self.req, self.proof).code, Code.CONFIRMED)
        self.assertEqual(self.count(), 1)


def _recover_once(path, issuer_key, receiver_key, reference, barrier):
    case = SignedTests()
    case.setUpClass()
    try:
        target = Target("inbox", "pilot", "a" * 64)
        request = AuthorizationContext.model_validate(operation())
        trusted = frozenset([receiver_key])
        with (
            patch.object(PermitIssuer, "issue") as issue,
            patch.object(SignedInbox, "accept") as send,
        ):
            box = SignedInbox(
                path, target, frozenset([issuer_key]), receiver_key, case.fail, case.verify
            )
            issuer = PermitIssuer(target, issuer_key, case.fail)
            connector = SignedConnector(issuer, send, trusted, case.verify)

            def lookup(req):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    result = box.probe(req)
                    if result is not RecoveryState.BUSY:
                        return result
                    time.sleep(0.01)
                return RecoveryState.BUSY

            # Start Node before competing for SQLite's immediate transaction.
            case.call("new")
            barrier.wait()
            result = lookup(request)
            case.assertIsInstance(result, Delivery)
            receipt = connector.reconcile(request, lambda _: result)
            case.assertEqual(receipt.code, Code.ALREADY_CONFIRMED)
            case.assertEqual(receipt.provider_reference, reference)
            issue.assert_not_called()
            send.assert_not_called()
    finally:
        case.doClassCleanups()
