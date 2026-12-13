import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from aegis.models import AuthorizationContext
from aegis.receiver import DeliveryIssuer, VerifiedInbox
from examples.export_pilot import Pilot, operation


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "inbox.db"
        self.key = secrets.token_bytes(32)
        self.issuer = DeliveryIssuer(self.key, "pilot", "a" * 64)
        self.box = VerifiedInbox(self.path, self.key, "pilot", "a" * 64)
        self.req = AuthorizationContext.model_validate(operation())
        self.proof = self.issuer.issue(self.req)

    def count(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT count(*) FROM verified_deliveries").fetchone()[0]

    def test_direct_paths(self):
        fake = DeliveryIssuer(secrets.token_bytes(32), "pilot", "a" * 64)
        for proof in (None, True, "APPROVE", "ALLOW", fake.issue(self.req), self.proof + "x"):
            self.assertFalse(self.box.accept(self.req, proof))
        for field, value in [
            ("request_id", "other"),
            ("audience", "other"),
            ("tool_revision", "v2"),
            ("tool", "other"),
            ("action", "other"),
            ("agent", "other"),
            ("resource", "other"),
            ("recipient", "backup@example.invalid"),
            ("content", "other"),
        ]:
            raw = operation()
            if field in ("content", "recipient"):
                raw["arguments"][field] = value
            elif field == "agent":
                raw[field]["agent_id"] = value
            elif field == "resource":
                raw[field]["identifier"] = value
            else:
                raw[field] = value
            self.assertFalse(self.box.accept(AuthorizationContext.model_validate(raw), self.proof))
        changed = VerifiedInbox(self.path, self.key, "pilot", "b" * 64)
        self.assertFalse(changed.accept(self.req, self.proof))
        self.assertEqual(self.count(), 0)
        self.assertTrue(self.box.accept(self.req, self.proof))

    def test_expiry(self):
        issued = int(self.proof[:10])
        for now in (issued - 1, issued + 30):
            with patch("aegis.receiver.time.time", return_value=now):
                self.assertFalse(self.box.accept(self.req, self.proof))
        self.assertEqual(self.count(), 0)

    def test_race_and_restart(self):
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda _: self.box.accept(self.req, self.proof), range(16)))
        self.assertEqual(sum(results), 1)
        reopened = VerifiedInbox(self.path, self.key, "pilot", "a" * 64)
        self.assertFalse(reopened.accept(self.req, self.proof))
        self.assertEqual(self.count(), 1)

    def test_storage_failure(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                "CREATE TRIGGER stop BEFORE INSERT ON verified_deliveries "
                "BEGIN SELECT RAISE(ABORT, 'offline'); END"
            )
        with self.assertRaises(sqlite3.Error):
            self.box.accept(self.req, self.proof)
        self.assertEqual(self.count(), 0)

    def test_lost_ack(self):
        host = Pilot(self.root, verified=True, lose_ack=True)
        req = operation()
        ref = host.submit(req).approval_reference
        self.assertEqual(host.records(), [])
        auth = host.human.evidence
        review = host.authority.review(ref, authentication=auth)
        host.authority.approve(ref, authentication=auth, expected_binding=review.binding)
        self.assertEqual(host.submit(req, ref).status.value, "OUTCOME_UNCERTAIN")
        self.assertEqual(host.submit(req, ref).status.value, "BLOCKED")
        self.assertEqual(len(host.records()), 1)
