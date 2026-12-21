"""Real Ed25519 provider fixture. Keys are ephemeral and never leave the Node process."""

import hashlib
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

from aegis import _checkpoint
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
    SignedReceipt,
    Target,
)
from examples.export_pilot import Pilot, operation


def seed(case, size):
    # Bulk-load real signed rows outside the timed region, before enrollment.
    def rows():
        for index in range(size):
            req = case.req.model_copy(update={"request_id": f"seed-{index}"})
            op, body, digest = case.target.snapshot(req)
            ref = f"{index:064x}"
            message = SignedReceipt(case.r, ref, b"").message(digest)
            yield case.target.receiver, op, body, digest, case.r, ref, case.signer(case.r)(message)

    with closing(sqlite3.connect(case.path)) as db, db:
        db.executemany("INSERT INTO signed_deliveries VALUES (?,?,?,?,?,?,?)", rows())


def reference_digest(db: sqlite3.Connection) -> bytes:
    h = hashlib.sha256(b"aegis-inbox-v1")
    for query in (
        "SELECT identity FROM inbox_enrollment",
        "SELECT key FROM revoked_issuers ORDER BY key",
        "SELECT receiver,op,body,digest,key,ref,sig FROM signed_deliveries ORDER BY receiver,op",
    ):
        h.update(b"T")
        for row in db.execute(query):
            h.update(b"R")
            for value in row:
                if isinstance(value, str):
                    h.update(b"S")
                    data = value.encode()
                elif isinstance(value, bytes):
                    h.update(b"B")
                    data = value
                else:
                    raise _checkpoint.CheckpointError("Invalid inbox record")
                h.update(len(data).to_bytes(8, "big"))
                h.update(data)
    return h.digest()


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

    def batch_items(self):
        requests = [self.req.model_copy(update={"request_id": f"item-{i}"}) for i in range(4)]
        return tuple((req, self.issuer.issue(req)) for req in requests)

    def test_batch_limits_independent_permits_and_conflicts(self):
        self.incremental()
        pairs = self.batch_items()
        for malformed in ((), pairs * 2, list(pairs)):
            with self.assertRaises(ValueError):
                self.box.accept_batch(malformed)
        req, proof = pairs[0]
        altered = req.model_copy(update={"tool_revision": "other"})
        for bad in (
            (req, "ALLOW"),
            (req, pairs[1][1]),
            (req, replace(proof, signature=b"x" * 64)),
            (altered, self.issuer.issue(altered)),
            (req,),
        ):
            self.assertEqual(
                self.box.accept_batch((*pairs[:3], bad)), (Delivery(Code.REFUSED),) * 4
            )
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.box.accept(req, proof).code, Code.CONFIRMED)
        conflict = (altered, self.issuer.issue(altered))
        self.assertEqual(
            self.box.accept_batch((pairs[1], conflict)), (Delivery(Code.CONFLICT),) * 2
        )
        self.assertEqual(self.count(), 1)

    def test_batch_expiration_and_revocation_roll_back_group(self):
        self.incremental()
        pairs = self.batch_items()
        now = pairs[-1][1].issued
        with patch("aegis.signed_delivery.time.time", side_effect=[now, now + 30]):
            self.assertEqual(self.box.accept_batch(pairs), (Delivery(Code.REFUSED),) * 4)
        self.assertEqual(self.count(), 0)
        other = PermitIssuer(self.target, self.b, self.signer(self.b))
        revoked = (pairs[0][0], other.issue(pairs[0][0]))
        self.box.revoke(self.b)
        self.assertEqual(
            self.box.accept_batch((*pairs[:3], revoked)), (Delivery(Code.REFUSED),) * 4
        )
        self.assertEqual(self.protected().probe(pairs[0][0]), RecoveryState.NOT_FOUND)
        self.assertEqual(self.count(), 0)

    def test_batch_partial_failure_and_checkpoint_failure_leave_no_effect(self):
        self.incremental()
        pairs = self.batch_items()
        sign = self.box._sign
        calls = 0

        def fail_last(message):
            nonlocal calls
            calls += 1
            if calls == 4:
                raise RuntimeError("signer offline")
            return sign(message)

        with patch.object(self.box, "_sign", fail_last), self.assertRaises(RuntimeError):
            self.box.accept_batch(pairs)
        self.assertEqual(calls, 4)
        self.assertEqual(self.count(), 0)
        with (
            patch.object(_checkpoint, "advance", side_effect=sqlite3.OperationalError),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.box.accept_batch(pairs)
        self.assertEqual(self.count(), 0)
        for req, _ in pairs:
            self.assertEqual(self.protected().probe(req), RecoveryState.NOT_FOUND)

    def test_batch_mixed_duplicates_and_tampering(self):
        self.incremental()
        a, b, c, d = self.batch_items()
        existing = self.box.accept(*a)
        results = self.box.accept_batch((b, a, b, c))
        self.assertEqual(
            [r.code for r in results],
            [Code.CONFIRMED, Code.ALREADY_CONFIRMED, Code.ALREADY_CONFIRMED, Code.CONFIRMED],
        )
        self.assertEqual(results[1].receipt, existing.receipt)
        self.assertEqual(results[0].receipt, results[2].receipt)
        self.assertEqual(self.count(), 3)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM signed_deliveries WHERE op=?", (a[0].request_id,))
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept_batch((d, b))
        self.assertEqual(self.count(), 2)

    def test_batch_concurrent_replay_recovers_same_receipts(self):
        self.incremental()
        pairs = self.batch_items()
        boxes = [self.protected() for _ in range(4)]
        start = threading.Barrier(4, timeout=15)

        def send(box):
            start.wait()
            return box.accept_batch(pairs)

        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(send, boxes))
        self.assertEqual(self.count(), 4)
        for index, (request, _) in enumerate(pairs):
            receipt = self.protected().probe(request).receipt
            self.assertCountEqual(
                [row[index].code for row in results],
                [Code.CONFIRMED] + [Code.ALREADY_CONFIRMED] * 3,
            )
            self.assertTrue(all(row[index].receipt == receipt for row in results))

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

    def test_recovery_refuses_tampered_rows_and_swapped_receipts(self):
        other = AuthorizationContext.model_validate({**operation(), "request_id": "export-2"})
        for req in (self.req, other):
            result = self.box.accept(req, self.issuer.issue(req))
            self.assertEqual(result.code, Code.CONFIRMED)

        select = "SELECT body,digest,key,ref,sig FROM signed_deliveries WHERE op=?"
        update = "UPDATE signed_deliveries SET body=?,digest=?,key=?,ref=?,sig=? WHERE op=?"
        with (
            closing(sqlite3.connect(self.path)) as db,
            patch.object(PermitIssuer, "issue") as issue,
            patch.object(SignedInbox, "accept") as send,
        ):
            connector = SignedConnector(self.issuer, send, frozenset([self.r]), self.verify)
            op = self.req.request_id
            original = db.execute(select, (op,)).fetchone()
            second = db.execute(select, (other.request_id,)).fetchone()
            cases = {
                "body": (second[0], *original[1:]),
                "digest": (original[0], second[1], *original[2:]),
                "key": (*original[:2], self.other, *original[3:]),
                "reference": (*original[:3], second[3], original[4]),
                "signature": (*original[:4], second[4]),
                "truncated signature": (*original[:4], original[4][:-1]),
                "swapped receipt": (*original[:2], *second[2:]),
            }
            for label, row in cases.items():
                with self.subTest(field=label):
                    self.assertNotEqual(row, original)
                    with db:
                        db.execute(update, (*row, op))
                    with self.assertRaises(ToolOutcomeUnknown):
                        connector.reconcile(self.req, self.box.probe)
                    self.assertEqual(db.execute(select, (op,)).fetchone(), row)
                    self.assertEqual(self.count(), 2)
            with db:
                db.execute(update, (*original, op))
            recovered = connector.reconcile(self.req, self.box.probe)
            self.assertEqual(recovered.provider_reference, original[3])
            issue.assert_not_called()
            send.assert_not_called()

    def copy_database(self, name):
        path = self.root / name
        with closing(sqlite3.connect(self.path)) as source, closing(sqlite3.connect(path)) as dest:
            source.backup(dest)
        return path

    def snapshot(self, name):
        path = self.copy_database(name)
        return SignedInbox(
            path, self.target, frozenset([self.a]), self.r, self.signer(self.r), self.verify
        )

    def test_restored_snapshots_and_missing_operation_never_trigger_resend(self):
        earlier = self.snapshot("before.db")
        original = self.box.accept(self.req, self.proof)
        self.assertEqual(original.code, Code.CONFIRMED)
        current = self.snapshot("after.db")
        partial = self.snapshot("missing.db")
        with closing(sqlite3.connect(self.root / "missing.db")) as db, db:
            db.execute("DELETE FROM signed_deliveries WHERE op=?", (self.req.request_id,))

        with (
            patch.object(PermitIssuer, "issue") as issue,
            patch.object(SignedInbox, "accept") as send,
        ):
            connector = SignedConnector(self.issuer, send, frozenset([self.r]), self.verify)
            for box in (earlier, partial):
                self.assertEqual(box.probe(self.req), RecoveryState.NOT_FOUND)
                with self.assertRaises(ToolOutcomeUnknown):
                    connector.reconcile(self.req, box.probe)
            recovered = connector.reconcile(self.req, current.probe)
            self.assertEqual(recovered.provider_reference, original.receipt.reference)
            issue.assert_not_called()
            send.assert_not_called()

    def test_delayed_retry_requires_live_permit_and_preserves_receipt(self):
        original = self.box.accept(self.req, self.proof)
        self.assertEqual(original.code, Code.CONFIRMED)
        reopened = self.open()
        with patch("aegis.signed_delivery.time.time", return_value=self.proof.issued + 86400):
            self.assertEqual(reopened.accept(self.req, self.proof), Delivery(Code.REFUSED))
            fresh = self.issuer.issue(self.req)
            self.assertEqual(
                reopened.accept(self.req, fresh), Delivery(Code.ALREADY_CONFIRMED, original.receipt)
            )
        self.assertEqual(self.count(), 1)

    def test_stale_snapshot_cannot_detect_rolled_back_delivery(self):
        # Negative control for the SQLite trust boundary, isolated from the live fixture.
        stale = self.snapshot("stale.db")
        with patch("aegis.signed_delivery.time.time", return_value=self.proof.issued):
            original = self.box.accept(self.req, self.proof)
            replay = stale.accept(self.req, self.proof)
        self.assertEqual(original.code, Code.CONFIRMED)
        self.assertEqual(replay.code, Code.CONFIRMED)
        self.assertNotEqual(replay.receipt, original.receipt)

    def protected(self, path=None, checkpoint=None):
        return SignedInbox(
            path or self.path,
            self.target,
            frozenset([self.a]),
            self.r,
            self.signer(self.r),
            self.verify,
            checkpoint=checkpoint or self.root / "witness.db",
        )

    def test_checkpoint_v1_compatibility_and_unrelated_tampering(self):
        # Independent implementation of the original byte framing. Check the
        # witness on disk, including enrollment, revocations and ordering.
        witness = self.root / "witness.db"
        for op in ("z-last", "a", "middle-123", "a-longer-id"):
            req = self.req.model_copy(update={"request_id": op})
            self.assertEqual(self.box.accept(req, self.issuer.issue(req)).code, Code.CONFIRMED)
        self.box.revoke(self.b)
        self.box.enroll_checkpoint(witness)
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)
        with closing(sqlite3.connect(self.path)) as db, closing(sqlite3.connect(witness)) as other:
            expected = reference_digest(db)
            self.assertEqual(other.execute("SELECT digest FROM checkpoint").fetchone(), (expected,))
            original = db.execute(
                "SELECT rowid,* FROM signed_deliveries WHERE op='z-last'"
            ).fetchone()
            for change in (
                "body=zeroblob(length(body))",
                "sig=zeroblob(64)",
                "sig=zeroblob(63)",
                "ref=CAST(ref AS BLOB)",
                "digest=substr(digest,2)",
                "key=zeroblob(33)",
                "op='renamed'",
                "receiver='other'",
            ):
                with self.subTest(change=change):
                    # Only constant expressions above touch this temporary fixture.
                    with db:
                        db.execute(f"UPDATE signed_deliveries SET {change} WHERE op='z-last'")
                    with self.assertRaises(_checkpoint.CheckpointError):
                        self.box.probe(self.req)
                    with self.assertRaises(_checkpoint.CheckpointError):
                        self.box.accept(self.req, self.proof)
                    with db:
                        db.execute(
                            "INSERT OR REPLACE INTO signed_deliveries "
                            "(rowid,receiver,op,body,digest,key,ref,sig) VALUES (?,?,?,?,?,?,?,?)",
                            original,
                        )
                    self.assertEqual(self.box.probe(self.req).code, Code.ALREADY_CONFIRMED)

    def incremental(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        self.box.set_incremental_checkpoint(enabled=True)

    def test_incremental_round_trip_and_no_downgrade_on_mismatch(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)
        for enabled in (True, False, True):
            self.box.set_incremental_checkpoint(enabled=enabled)
            self.assertEqual(self.protected().probe(self.req).code, Code.ALREADY_CONFIRMED)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM signed_deliveries")
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.set_incremental_checkpoint(enabled=False)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()

    def test_incremental_witness_write_failure_rolls_back(self):
        self.incremental()
        with closing(sqlite3.connect(self.root / "witness.db")) as db, db:
            db.execute(
                "CREATE TRIGGER stop BEFORE UPDATE ON checkpoint "
                "BEGIN SELECT RAISE(ABORT,'offline'); END"
            )
        with self.assertRaises(sqlite3.Error):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.box.probe(self.req), RecoveryState.NOT_FOUND)
        self.assertEqual(self.protected().probe(self.req), RecoveryState.NOT_FOUND)

    def test_incremental_upgrade_requires_verified_baseline(self):
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.set_incremental_checkpoint(enabled=True)
        self.box.enroll_checkpoint(self.root / "witness.db")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO revoked_issuers VALUES (?)", (self.a,))
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.set_incremental_checkpoint(enabled=True)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()

    def test_incremental_warm_cold_and_unrelated_corruption(self):
        seed(self, 500)
        self.incremental()
        before = self.box._blocks._blocks
        self.assertGreater(len(before), 3)
        result = self.box.accept(self.req, self.proof)
        self.assertEqual(result.code, Code.CONFIRMED)
        after = self.box._blocks._blocks
        self.assertTrue(any(a is b for a, b in zip(before, after, strict=False)))
        self.assertTrue(any(a is not b for a, b in zip(before, after, strict=False)))
        self.assertEqual(self.protected().recover(self.req).receipt, result.receipt)
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.ALREADY_CONFIRMED)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE signed_deliveries SET sig=zeroblob(64) WHERE op='seed-225'")
        for _ in range(2):
            with self.assertRaises(_checkpoint.CheckpointError):
                self.box.probe(self.req)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept(self.req, self.proof)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()
        self.assertEqual(self.count(), 501)

    def test_incremental_rollback_and_revocation(self):
        self.incremental()
        stale = self.protected(shutil.copyfile(self.path, self.root / "old.db"))
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)
        with self.assertRaises(_checkpoint.CheckpointError):
            stale.accept(self.req, self.proof)
        prior = self.protected(shutil.copyfile(self.path, self.root / "prior.db"))
        self.box.revoke(self.a)
        self.assertEqual(self.protected().accept(self.req, self.proof).code, Code.REFUSED)
        with self.assertRaises(_checkpoint.CheckpointError):
            prior.recover(self.req)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM revoked_issuers")
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept(self.req, self.proof)

    def test_incremental_corrupt_witness_and_limits(self):
        self.incremental()
        with (
            patch.object(self.box._blocks, "max_bytes", 1),
            self.assertRaises(_checkpoint.CheckpointError),
        ):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)
        with closing(sqlite3.connect(self.root / "witness.db")) as db, db:
            db.execute("UPDATE checkpoint SET digest=?", (b"AEGIS2:bad",))
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)

    def test_incremental_invalid_capacity_rejected(self):
        for limit in (False, True, 0, -1, 1.5, "128", None):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                SignedInbox(
                    self.path,
                    self.target,
                    frozenset([self.a]),
                    self.r,
                    self.signer(self.r),
                    self.verify,
                    checkpoint_max_bytes=limit,
                )

    def test_incremental_limit_checked_before_serialization(self):
        from unittest.mock import Mock

        db = Mock()
        db.execute.return_value.fetchone.side_effect = [("delete",), (4096,), (32769,)]
        with self.assertRaises(_checkpoint.CheckpointError):
            _checkpoint.BlockCache().digest(db)
        db.serialize.assert_not_called()

    def test_incremental_cache_bound_does_not_change_root(self):
        seed(self, 500)
        self.incremental()
        with closing(self.box._connect()) as db:
            db.execute("BEGIN")
            full = self.box._blocks.digest(db)
            for blocks in (0, 1, 2, 64):
                with (
                    self.subTest(blocks=blocks),
                    patch.object(_checkpoint, "_CACHED_BLOCKS", blocks),
                ):
                    self.assertEqual(self.box._blocks.digest(db), full)
                    self.assertLessEqual(len(self.box._blocks._blocks), blocks)
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)

    def test_incremental_uncached_suffix_is_verified_every_time(self):
        seed(self, 500)
        self.incremental()
        with patch.object(_checkpoint, "_CACHED_BLOCKS", 1):
            self.assertEqual(self.box.probe(self.req), RecoveryState.NOT_FOUND)
            self.assertEqual(len(self.box._blocks._blocks), 1)
            self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)
            cached = self.box._blocks._blocks[0][0]
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE signed_deliveries SET sig=zeroblob(64) WHERE op='seed-450'")
            with self.assertRaises(_checkpoint.CheckpointError):
                self.box.probe(self.req)
            self.assertEqual(self.box._blocks._blocks[0][0], cached)
            with self.assertRaises(_checkpoint.CheckpointError):
                self.box.accept(self.req, self.proof)
            with self.assertRaises(_checkpoint.CheckpointError):
                self.box.revoke(self.a)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()

    def test_incremental_limit_crossing_keeps_previous_witness(self):
        self.incremental()
        box = SignedInbox(
            self.path,
            self.target,
            frozenset([self.a]),
            self.r,
            self.signer(self.r),
            self.verify,
            checkpoint=self.root / "witness.db",
            checkpoint_max_bytes=self.path.stat().st_size,
        )
        raw = self.req.model_dump(mode="json")
        raw["arguments"] = {"large": ["x" * 4000] * 7}
        req = AuthorizationContext.model_validate(raw)
        permit = self.issuer.issue(req)
        with self.assertRaises(_checkpoint.CheckpointError):
            box.accept(req, permit)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.protected().probe(req), RecoveryState.NOT_FOUND)
        self.assertEqual(self.box.accept(req, permit).code, Code.CONFIRMED)
        with self.assertRaises(_checkpoint.CheckpointError):
            box.probe(req)
        self.assertEqual(self.count(), 1)

    def test_parallel_leaf_hashes_match_serial_at_boundaries(self):
        block = _checkpoint._BLOCK
        data = memoryview(b"".join(bytes([i]) * block for i in range(13)))
        with patch.object(_checkpoint, "_PARALLEL_THRESHOLD", 3 * block):
            for size in (0, 1, 3 * block - 1, 3 * block, 3 * block + 1, 10 * block, len(data) - 1):
                with self.subTest(size=size):
                    expected = b"".join(
                        hashlib.sha256(data[i : min(i + block, size)]).digest()
                        for i in range(0, size, block)
                    )
                    self.assertEqual(_checkpoint._suffix_hashes(data[:size]), expected)

    def test_parallel_delivery_reopens_serially_and_detects_unrelated_changes(self):
        seed(self, 500)
        self.incremental()
        with (
            patch.object(_checkpoint, "_CACHED_BLOCKS", 1),
            patch.object(_checkpoint, "_PARALLEL_THRESHOLD", 1),
        ):
            pairs = self.batch_items()
            results = self.box.accept_batch(pairs)
            self.assertEqual([r.code for r in results], [Code.CONFIRMED] * 4)
        serial = self.protected()
        for (req, _), result in zip(pairs, results, strict=True):
            self.assertEqual(serial.recover(req).receipt, result.receipt)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE signed_deliveries SET sig=zeroblob(64) WHERE op='seed-250'")
        with (
            patch.object(_checkpoint, "_CACHED_BLOCKS", 1),
            patch.object(_checkpoint, "_PARALLEL_THRESHOLD", 1),
        ):
            with self.assertRaises(_checkpoint.CheckpointError):
                self.box.probe(self.req)
            with self.assertRaises(_checkpoint.CheckpointError):
                self.box.accept_batch(pairs)

    def test_parallel_worker_failure_before_witness_write_rolls_back_batch(self):
        seed(self, 500)
        self.incremental()
        pairs = self.batch_items()
        original = _checkpoint._leaf_hashes
        owner = threading.current_thread()
        writing = threading.Event()
        advance = _checkpoint.advance

        def begin_advance(*args):
            writing.set()
            advance(*args)

        def failing_worker(view):
            if writing.is_set() and threading.current_thread() is not owner:
                raise RuntimeError("hash worker failed")
            return original(view)

        with (
            patch.object(_checkpoint, "_CACHED_BLOCKS", 1),
            patch.object(_checkpoint, "_PARALLEL_THRESHOLD", 1),
            patch.object(_checkpoint, "advance", begin_advance),
            patch.object(_checkpoint, "_leaf_hashes", failing_worker),
            self.assertRaisesRegex(RuntimeError, "hash worker failed"),
        ):
            self.box.accept_batch(pairs)
        self.assertEqual(self.count(), 500)
        self.assertEqual(self.protected().probe(pairs[0][0]), RecoveryState.NOT_FOUND)
        self.assertEqual(self.box.accept_batch(pairs)[0].code, Code.CONFIRMED)

    def test_incremental_wal_upgrade_refused(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.set_incremental_checkpoint(enabled=True)
        self.assertEqual(self.protected().probe(self.req), RecoveryState.NOT_FOUND)

    def test_incremental_process_exit_quarantines_inbox(self):
        self.assertEqual(self.run_crash_writer("incremental").returncode, 73)
        self.assertEqual(self.count(), 0)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()

    def test_batch_process_exit_quarantines_all_four_deliveries(self):
        self.assertEqual(self.run_crash_writer("batch").returncode, 73)
        self.assertEqual(self.count(), 0)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()

    def test_checkpoint_blocks_restored_database_and_missing_configuration(self):
        legacy = self.open()
        self.copy_database("unenrolled.db")
        self.box.enroll_checkpoint(self.root / "witness.db")
        with self.assertRaises(_checkpoint.CheckpointError):
            self.open()
        self.copy_database("before.db")
        stale = self.protected(self.root / "before.db")
        original = self.box.accept(self.req, self.proof)
        self.assertEqual(original.code, Code.CONFIRMED)
        for path in ("unenrolled.db", "before.db"):
            with self.assertRaises(_checkpoint.CheckpointError):
                self.protected(self.root / path)
        for box in (legacy, stale):
            with self.assertRaises(_checkpoint.CheckpointError):
                box.accept(self.req, self.proof)
            with self.assertRaises(_checkpoint.CheckpointError):
                box.recover(self.req)
            with self.assertRaises(_checkpoint.CheckpointError):
                box.revoke(self.a)
            connector = SignedConnector(self.issuer, box.accept, frozenset([self.r]), self.verify)
            with self.assertRaises(ToolOutcomeUnknown):
                connector.reconcile(self.req, box.probe)
        self.copy_database("good.db")
        good = self.protected(self.root / "good.db")
        self.assertEqual(good.recover(self.req).receipt, original.receipt)
        self.assertEqual(good.accept(self.req, self.proof).code, Code.ALREADY_CONFIRMED)
        self.assertEqual(self.count(), 1)

    def test_checkpoint_covers_revocations_and_deleted_rows(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        self.assertEqual(self.box.accept(self.req, self.proof).code, Code.CONFIRMED)
        self.copy_database("prior.db")
        prior = self.protected(self.root / "prior.db")
        self.box.revoke(self.a)
        with self.assertRaises(_checkpoint.CheckpointError):
            prior.accept(self.req, self.proof)
        self.assertEqual(self.protected().accept(self.req, self.proof).code, Code.REFUSED)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM signed_deliveries")
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.probe(self.req)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)

    def test_checkpoint_missing_corrupt_or_unwritable(self):
        witness = self.root / "witness.db"
        witness.touch()
        with self.assertRaises(FileExistsError):
            self.box.enroll_checkpoint(witness)
        self.assertEqual(witness.stat().st_size, 0)
        witness = self.root / "valid.db"
        self.box.enroll_checkpoint(witness)
        missing = self.root / "missing.db"
        with self.assertRaises(sqlite3.Error):
            self.protected(checkpoint=missing)
        self.assertFalse(missing.exists())
        with closing(sqlite3.connect(witness)) as db, db:
            db.execute(
                "CREATE TRIGGER stop BEFORE UPDATE ON checkpoint "
                "BEGIN SELECT RAISE(ABORT,'offline'); END"
            )
        with self.assertRaises(sqlite3.Error):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)
        with closing(sqlite3.connect(witness)) as db, db:
            db.execute("DELETE FROM checkpoint")
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)

    def test_checkpoint_interrupted_between_commits_quarantines_inbox(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        advance = _checkpoint.advance

        def interrupt(*args):
            advance(*args)
            raise RuntimeError("interrupted")

        with patch.object(_checkpoint, "advance", interrupt), self.assertRaises(RuntimeError):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()
        with self.assertRaises(_checkpoint.CheckpointError):
            self.box.accept(self.req, self.proof)

    def test_checkpoint_only_one_cloned_writer_commits(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        self.copy_database("clone.db")
        self.check_cloned_writers()

    def test_incremental_cloned_writers(self):
        self.incremental()
        shutil.copyfile(self.path, self.root / "clone.db")
        self.check_cloned_writers()

    def check_cloned_writers(self):
        clone = self.protected(self.root / "clone.db")
        barrier = threading.Barrier(2, timeout=15)
        advance = _checkpoint.advance

        def simultaneous(*args):
            barrier.wait()
            advance(*args)

        def write(box):
            try:
                return box.accept(self.req, self.proof).code
            except _checkpoint.CheckpointError:
                return None

        with patch.object(_checkpoint, "advance", simultaneous), ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(write, [clone, self.box]), [Code.CONFIRMED, None])
        with closing(sqlite3.connect(self.root / "clone.db")) as db:
            other = db.execute("SELECT count(*) FROM signed_deliveries").fetchone()[0]
        self.assertEqual(self.count() + other, 1)

    def test_checkpoint_shared_writers_keep_one_receipt(self):
        self.box.enroll_checkpoint(self.root / "witness.db")
        self.check_shared_writers()

    def test_incremental_shared_writers(self):
        self.incremental()
        self.check_shared_writers()

    def check_shared_writers(self):
        workers = [self.protected() for _ in range(4)]
        start = threading.Barrier(4, timeout=15)

        def send(worker):
            start.wait()
            return worker.accept(self.req, self.proof)

        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(send, workers))
        self.assertCountEqual(
            [entry.code for entry in results], [Code.CONFIRMED] + [Code.ALREADY_CONFIRMED] * 3
        )
        receipt = self.protected().probe(self.req).receipt
        self.assertTrue(all(entry.receipt == receipt for entry in results))
        self.assertEqual(self.count(), 1)

    def test_checkpoint_process_exit_before_inbox_commit(self):
        child = self.run_crash_writer("checkpoint")
        self.assertEqual(child.returncode, 73)
        self.assertEqual(self.count(), 0)
        with self.assertRaises(_checkpoint.CheckpointError):
            self.protected()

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
if sys.argv[2] in ('checkpoint', 'incremental', 'batch'):
    box.enroll_checkpoint(case.root / 'witness.db')
if sys.argv[2] in ('incremental', 'batch'):
    box.set_incremental_checkpoint(enabled=True)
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
        if sql == 'COMMIT' and db.total_changes == (4 if sys.argv[2] == 'batch' else 1):
            os._exit(73)
    db.set_trace_callback(trace)
    return db
box._connect = crash_connection
if sys.argv[2] == 'batch':
    case.req = req
    case.issuer = PermitIssuer(case.target,case.a,case.signer(case.a))
    box.accept_batch(case.batch_items())
else:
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

    def test_repeated_lost_confirmations_under_writer_contention(self):
        deliveries = []

        def drop_reply(req, permit):
            deliveries.append(self.box.accept(req, permit))
            raise TimeoutError

        connector = SignedConnector(self.issuer, drop_reply, frozenset([self.r]), self.verify)

        def blocked(req):
            state = self.box.probe(req)
            self.assertEqual(state, RecoveryState.BUSY)
            with self.assertRaises(ToolOutcomeUnknown):
                connector.reconcile(req, lambda _: state)

        def lookup(req):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                result = self.box.probe(req)
                if result is not RecoveryState.BUSY:
                    return result
                time.sleep(0.01)
            return RecoveryState.BUSY

        def recover(req, barrier):
            barrier.wait(timeout=15)
            return connector.reconcile(req, lookup)

        with (
            ThreadPoolExecutor(max_workers=4) as pool,
            closing(sqlite3.connect(self.path)) as db,
        ):
            for index in range(12):
                req = AuthorizationContext.model_validate(
                    {**operation(), "request_id": f"export-{index}"}
                )
                with self.assertRaises(ToolOutcomeUnknown):
                    connector(req)
                self.assertEqual(deliveries[-1].code, Code.CONFIRMED)
                expected = deliveries[-1].receipt.reference
                with patch.object(PermitIssuer, "issue") as issue:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        waiting = [pool.submit(blocked, req) for _ in range(4)]
                        for future in waiting:
                            future.result(timeout=15)
                    start = threading.Barrier(4)
                    readers = [pool.submit(recover, req, start) for _ in range(4)]
                    for future in readers:
                        receipt = future.result(timeout=30)
                        self.assertEqual(receipt.code, Code.ALREADY_CONFIRMED)
                        self.assertEqual(receipt.provider_reference, expected)
                    issue.assert_not_called()
                self.assertEqual(len(deliveries), index + 1)
                self.assertEqual(self.count(), index + 1)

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
