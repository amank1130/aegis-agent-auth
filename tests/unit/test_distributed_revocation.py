import multiprocessing
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from threading import Event

from aegis import ApprovalReview, ConnectorReceipt, ReceiptCode, SQLiteAuditJournal
from examples.document_vault import Vault
from examples.shared_vault_sessions import SharedSessions


def serve(root, channel, entered, release):
    sessions = SharedSessions(root / "access.db")

    def deliver(request):
        body = (root / "source").read_bytes()
        if sha256(body).hexdigest() != request.arguments["version"]:
            raise ValueError("VERSION_CHANGED")
        entered.set()  # SDK admission already committed.
        if not release.wait(10):
            raise TimeoutError
        if request.arguments["destination"] != "review-room":
            raise ValueError("UNEXPECTED_DESTINATION")
        with (root / "inbox" / "delivery").open("xb") as f:
            f.write(body)
        return ConnectorReceipt(
            operation_id=request.request_id,
            code=ReceiptCode.CONFIRMED,
            provider_reference="fixture",
        )

    vault = Vault(root, export_connector=deliver)
    channel.send(os.getpid())
    try:
        while True:
            cmd, args = channel.recv()
            if cmd == "stop":
                return
            if cmd == "submit":
                result = sessions.execute(vault, *args)
                reply = (
                    result.status.value,
                    result.authorization.reason.value,
                    result.approval_reference,
                )
            elif cmd == "review":
                review = vault.authority.review(*args, authentication=vault.human.evidence)
                if not isinstance(review, ApprovalReview):
                    raise ValueError("REVIEW_FAILED")
                reply = (review.request.model_dump(mode="json"), review.binding)
            elif cmd == "approve":
                ref, binding = args
                reply = vault.authority.approve(
                    ref, expected_binding=binding, authentication=vault.human.evidence
                ).state.value
            else:
                raise ValueError("UNKNOWN_COMMAND")
            channel.send(reply)
    finally:
        channel.close()


class DistributedRevocationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.body = os.urandom(64)
        (self.root / "source").write_bytes(self.body)
        (self.root / "inbox").mkdir()
        self.sessions = SharedSessions(self.root / "access.db")
        self.token = self.sessions.issue()
        self.ctx = multiprocessing.get_context("spawn")
        self.entered, self.release = self.ctx.Event(), self.ctx.Event()
        self.release.set()
        self.req = dict(
            request_id="reviewed",
            audience="vault",
            agent=dict(agent_id="analyst", scope="lab"),
            tool="export",
            tool_revision="v1",
            action="send",
            resource=dict(kind="document", identifier="design"),
            arguments=dict(
                document="design", version=sha256(self.body).hexdigest(), destination="review-room"
            ),
        )
        self.start_worker()
        self.addCleanup(self.stop_worker)

    def start_worker(self):
        self.channel, child = self.ctx.Pipe()
        self.worker = self.ctx.Process(
            target=serve, args=(self.root, child, self.entered, self.release)
        )
        self.worker.start()
        child.close()
        self.assertTrue(self.channel.poll(15))
        self.assertNotEqual(os.getpid(), self.channel.recv())

    def stop_worker(self):
        self.release.set()
        if self.worker.is_alive():
            self.channel.send(("stop", ()))
            self.worker.join(10)
        if self.worker.is_alive():
            self.worker.terminate()
            self.worker.join()
        self.channel.close()
        self.assertEqual(self.worker.exitcode, 0)

    def call(self, cmd, *args):
        self.channel.send((cmd, args))
        self.assertTrue(self.channel.poll(20))
        return self.channel.recv()

    def approve(self):
        status, _, ref = self.call("submit", self.token, self.req, None)
        self.assertEqual(status, "BLOCKED")
        snapshot, binding = self.call("review", ref)
        for key, value in self.req.items():
            self.assertEqual(snapshot[key], value)
        self.assertEqual(self.call("approve", ref, binding), "APPROVED")
        return ref

    def test_revoked_reference_on_both_hosts_and_restart(self):
        ref = self.approve()
        self.sessions.revoke(self.token)
        local = Vault(self.root)
        result = self.sessions.execute(local, self.token, self.req, ref)
        self.assertEqual(result.authorization.reason.value, "UNVERIFIED_IDENTITY")
        for restart in (False, True):
            if restart:
                self.stop_worker()
                self.start_worker()
            self.assertEqual(
                self.call("submit", self.token, self.req, ref)[:2],
                ("BLOCKED", "UNVERIFIED_IDENTITY"),
            )
            self.assertEqual(list((self.root / "inbox").iterdir()), [])
            self.assertEqual(local.journal.read_events()[-1].reason.value, "UNVERIFIED_IDENTITY")

    def test_execution_orders_before_overlapping_revocation(self):
        ref = self.approve()
        self.release.clear()
        self.channel.send(("submit", (self.token, self.req, ref)))
        self.assertTrue(self.entered.wait(10))
        started = Event()

        def revoke():
            started.set()
            self.sessions.revoke(self.token)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(revoke)
            self.assertTrue(started.wait(5))
            try:
                self.assertFalse(future.done())
                self.assertEqual(list((self.root / "inbox").iterdir()), [])
                events = SQLiteAuditJournal(self.root / "audit.sqlite3").read_events()
                self.assertEqual(events[-1].kind.value, "ADMISSION")
            finally:
                self.release.set()
            future.result(timeout=15)
        self.assertTrue(self.channel.poll(10))
        self.assertEqual(self.channel.recv()[0], "SUCCEEDED")
        self.assertEqual((self.root / "inbox" / "delivery").read_bytes(), self.body)
        self.assertEqual(
            self.call("submit", self.token, self.req, ref)[:2], ("BLOCKED", "UNVERIFIED_IDENTITY")
        )
        with closing(sqlite3.connect(self.root / "access.db")) as db:
            self.assertEqual(
                db.execute("SELECT event FROM ordering ORDER BY rowid").fetchall(),
                [("BLOCKED",), ("SUCCEEDED",), ("revoked",), ("BLOCKED",)],
            )
