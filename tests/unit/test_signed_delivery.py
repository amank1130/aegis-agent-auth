"""Real Ed25519 provider fixture. Keys are ephemeral and never leave the Node process."""

import json
import shutil
import sqlite3
import subprocess
import tempfile
import threading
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
from aegis.signed_delivery import Delivery, PermitIssuer, SignedConnector, SignedInbox, Target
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
