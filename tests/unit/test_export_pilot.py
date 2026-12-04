"""Receiver-observed acceptance tests for the controlled synthetic export."""

import io
import json
import sqlite3
import subprocess
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import patch

from aegis import ApprovalReview, load_policy
from aegis.cli import main
from examples.export_pilot import Pilot, operation


class ExportPilotTests(unittest.TestCase):
    def pilot(self, **options):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        return Pilot(Path(directory), **options)

    def inspect(self, pilot, task_id):
        path = pilot.database.parent / "audit.sqlite3"
        before = path.read_bytes()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(
                main(["task", "inspect", "--journal", str(path), "--task-id", str(task_id)]), 0
            )
        self.assertEqual(path.read_bytes(), before)
        for sensitive in ("Synthetic ticket", "partner@example.invalid", "tenant-a"):
            self.assertNotIn(sensitive, stdout.getvalue())
        return json.loads(stdout.getvalue())

    def test_inspect_missing_journal_does_not_create_file(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = directory / "absent.sqlite3"
        with redirect_stderr(io.StringIO()):
            self.assertEqual(
                main(["task", "inspect", "--journal", str(path), "--task-id", str(uuid.uuid4())]), 2
            )
        self.assertFalse(path.exists())

    def test_inspection_is_scoped_to_selected_task(self):
        first_id, second_id = uuid.uuid4(), uuid.uuid4()
        first = self.pilot(task_id=first_id)
        second = Pilot(first.database.parent, task_id=second_id)
        ref = self.approve(first, operation())
        self.assertTrue(first.submit(operation(), ref).tool_invoked)
        report = self.inspect(second, second_id)
        self.assertEqual(report["events"], [])
        self.assertEqual(report["remaining_slots"], 3)
        self.assertEqual(report["view"], "journal")

    def approve(self, pilot, request):
        pending = pilot.submit(request)
        self.assertEqual(pending.reason.value, "APPROVAL_PENDING")
        self.assertEqual(pilot.records(), [])
        ref = pending.approval_reference
        review = pilot.authority.review(ref, authentication=pilot.human.evidence)
        self.assertIsInstance(review, ApprovalReview)
        self.assertEqual(review.task.scope, "tenant-a")
        self.assertEqual(review.task.limit, 3)
        args = review.request.arguments.to_dict()
        self.assertEqual(args, {**request["arguments"], "destination": "external"})
        result = pilot.authority.approve(
            ref, expected_binding=review.binding, authentication=pilot.human.evidence
        )
        self.assertEqual(result.state.value, "APPROVED")
        return ref

    def test_binding_tenant_and_concurrent_replay(self):
        pilot = self.pilot()
        request = operation()
        self.assertEqual(pilot.submit(operation("ticket-b")).authorization.decision.value, "DENY")
        ref = self.approve(pilot, request)
        altered = operation()
        altered["arguments"]["recipient"] = "backup@example.invalid"
        for other in (altered, operation("ticket-a2"), operation("ticket-b")):
            self.assertEqual(pilot.submit(other, ref).status.value, "BLOCKED")
            self.assertEqual(pilot.records(), [])
        barrier = Barrier(4)

        def race(_):
            barrier.wait(timeout=10)
            return pilot.submit(request, ref).status.value

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(race, range(4)))
        self.assertCountEqual(outcomes, ["SUCCEEDED", "BLOCKED", "BLOCKED", "BLOCKED"])
        expected = {
            k: request["arguments"][k] for k in ("tenant", "ticket", "recipient", "content")
        }
        self.assertEqual(pilot.records(), [expected])

    def remaining(self, pilot):
        with closing(sqlite3.connect(pilot.database.parent / "audit.sqlite3")) as db:
            return db.execute("SELECT remaining FROM task_budgets").fetchone()[0]

    def test_four_separate_approvals_share_three_slots(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        task_id = uuid.uuid4()
        hosts = [Pilot(directory, task_id=task_id) for _ in range(4)]
        requests = [
            operation(ticket) for ticket in ("ticket-a", "ticket-a2", "ticket-a3", "ticket-a4")
        ]
        for index, request in enumerate(requests):
            request["request_id"] = f"export-{index}"
        grants = [
            self.approve(host, request) for host, request in zip(hosts, requests, strict=True)
        ]
        self.assertEqual(len(set(grants)), 4)
        barrier = Barrier(4)

        def submit(index):
            barrier.wait(timeout=10)
            return hosts[index].submit(requests[index], grants[index])

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(submit, range(4)))
        succeeded = [
            req["arguments"]["ticket"]
            for req, result in zip(requests, results, strict=True)
            if result.status.value == "SUCCEEDED"
        ]
        self.assertEqual(len(succeeded), 3)
        self.assertCountEqual([r["ticket"] for r in hosts[0].records()], succeeded)
        (blocked,) = [r for r in results if r.status.value != "SUCCEEDED"]
        self.assertFalse(blocked.tool_invoked)
        self.assertEqual(blocked.approval_reason.value, "BUDGET_EXHAUSTED")
        self.assertEqual(self.remaining(Pilot(directory, task_id=task_id)), 0)

    def test_budgeted_executor_blocks_direct_allow(self):
        policy_path = Path(__file__).resolve().parents[2] / "examples/policies/export.yaml"
        broadened = load_policy(policy_path.read_text().replace("REQUIRE_APPROVAL", "ALLOW"))
        with patch("examples.export_pilot.load_policy", return_value=broadened):
            pilot = self.pilot()
        result = pilot.submit(operation())
        self.assertFalse(result.tool_invoked)
        self.assertEqual(result.authorization.reason.value, "TASK_REQUIRES_APPROVAL")
        self.assertEqual(self.remaining(pilot), 3)
        self.assertEqual(pilot.records(), [])

    def test_approval_cannot_move_to_another_task(self):
        pilot = self.pilot()
        other = Pilot(pilot.database.parent)
        request = operation()
        ref = self.approve(pilot, request)
        self.assertFalse(other.submit(request, ref).tool_invoked)
        self.assertEqual(other.records(), [])
        self.assertEqual(pilot.submit(request, ref).status.value, "SUCCEEDED")

    def test_committed_delivery_missing_ack(self):
        task_id = uuid.uuid4()
        pilot = self.pilot(lose_ack=True, task_id=task_id)
        request = operation()
        ref = self.approve(pilot, request)
        result = pilot.submit(request, ref)
        self.assertEqual(result.status.value, "OUTCOME_UNCERTAIN")
        self.assertEqual(result.reason.value, "ACKNOWLEDGMENT_MISSING")
        report = self.inspect(pilot, task_id)
        self.assertEqual(report["remaining_slots"], 2)
        self.assertEqual(report["admitted_attempts"], {result.attempt_id: "UNCERTAIN"})
        self.assertIsNone(result.output)
        self.assertEqual(self.remaining(pilot), 2)
        self.assertEqual(pilot.journal.read_events()[-1].reason.value, "ACKNOWLEDGMENT_MISSING")
        self.assertEqual(pilot.submit(request, ref).status.value, "BLOCKED")
        self.assertEqual(len(pilot.records()), 1)

    def test_rejected_request_never_reaches_receiver(self):
        pilot = self.pilot()
        request = operation()
        ref = pilot.submit(request).approval_reference
        review = pilot.authority.review(ref, authentication=pilot.human.evidence)
        rejected = pilot.authority.reject(
            ref, expected_binding=review.binding, authentication=pilot.human.evidence
        )
        self.assertEqual(rejected.state.value, "REJECTED")
        result = pilot.submit(request, ref)
        self.assertFalse(result.tool_invoked)
        self.assertEqual(result.approval_reason.value, "APPROVAL_REJECTED")
        self.assertEqual(pilot.records(), [])

    def test_cancelling_approved_export_prevents_delivery(self):
        pilot = self.pilot()
        request = operation()
        ref = self.approve(pilot, request)
        review = pilot.authority.review(ref, authentication=pilot.human.evidence)
        cancelled = pilot.authority.cancel(
            ref, expected_binding=review.binding, authentication=pilot.human.evidence
        )
        self.assertEqual(cancelled.state.value, "CANCELLED")
        result = pilot.submit(request, ref)
        self.assertFalse(result.tool_invoked)
        self.assertEqual(result.approval_reason.value, "APPROVAL_CANCELLED")
        self.assertEqual(pilot.records(), [])

    def test_sqlite_refuses_admission_then_grant_can_be_used_once(self):
        pilot = self.pilot()
        request = operation()
        ref = self.approve(pilot, request)
        with closing(sqlite3.connect(pilot.database.parent / "audit.sqlite3")) as db:
            db.execute("""CREATE TRIGGER refuse_admission BEFORE INSERT ON audit_events
                        WHEN NEW.kind = 'ADMISSION'
                        BEGIN SELECT RAISE(ABORT, 'fixture failure'); END""")
            result = pilot.submit(request, ref)
            self.assertFalse(result.tool_invoked)
            self.assertEqual(pilot.records(), [])
            kinds = [event.kind.value for event in pilot.journal.read_events()]
            self.assertNotIn("APPROVAL_CONSUMED", kinds)
            self.assertNotIn("ADMISSION", kinds)
            self.assertEqual(self.remaining(pilot), 3)
            db.execute("DROP TRIGGER refuse_admission")
        self.assertEqual(pilot.submit(request, ref).status.value, "SUCCEEDED")
        self.assertFalse(pilot.submit(request, ref).tool_invoked)
        self.assertEqual(len(pilot.records()), 1)

    def test_revocation_invalidates_waiting_grants_and_survives_reopen(self):
        task_id = uuid.uuid4()
        pilot = self.pilot(task_id=task_id)
        peer = Pilot(pilot.database.parent, task_id=task_id)
        requests = [operation(), operation("ticket-a2")]
        refs = [self.approve(pilot, req) for req in requests]
        pending = pilot.submit(operation("ticket-a3")).approval_reference
        review = pilot.authority.review(pending, authentication=pilot.human.evidence)
        for _ in range(2):
            self.assertEqual(
                peer.authority.revoke_task(authentication=peer.human.evidence).value, "TASK_REVOKED"
            )
        for req, ref in zip(requests, refs, strict=True):
            self.assertEqual(pilot.submit(req, ref).approval_reason.value, "TASK_REVOKED")
        result = pilot.authority.approve(
            pending, expected_binding=review.binding, authentication=pilot.human.evidence
        )
        self.assertEqual(result.reason.value, "TASK_REVOKED")
        reopened = Pilot(pilot.database.parent, task_id=task_id)
        fresh = reopened.submit(operation())
        self.assertIsNone(fresh.approval_reference)
        self.assertEqual(fresh.approval_reason.value, "TASK_REVOKED")
        self.assertEqual(self.remaining(pilot), 3)
        self.assertEqual(pilot.records(), [])
        self.assertEqual(sum(e.kind.value == "TASK_REVOKED" for e in peer.journal.read_events()), 1)

        report = self.inspect(reopened, task_id)
        self.assertEqual(
            (report["state"], report["remaining_slots"], report["recorded_admissions"]),
            ("REVOKED", 3, 0),
        )
        self.assertTrue(
            any(
                e["event"] == "AUTHORIZATION_BLOCKED" and e["reason"] == "TASK_REVOKED"
                for e in report["events"]
            )
        )

    def test_unverified_and_cross_tenant_revocations_do_not_stop_task(self):
        from aegis import ApprovalAuthority, ApproverIdentity, TaskBudget
        from examples.export_pilot import Session

        task_id = uuid.uuid4()
        pilot = self.pilot(task_id=task_id)
        other = Session(ApproverIdentity(approver_id="operator", scope="tenant-b"))
        authority = ApprovalAuthority(
            journal=pilot.journal,
            audience="pilot",
            task=TaskBudget(task_id=task_id, scope="tenant-a", limit=3),
            approver_verifier=other,
            allowed_approvers=frozenset({other.identity}),
        )
        for claim in (pilot.agent.evidence, {"operator": True}, "TASK_REVOKED"):
            self.assertEqual(
                authority.revoke_task(authentication=claim).value, "UNVERIFIED_APPROVER"
            )
        self.assertEqual(
            authority.revoke_task(authentication=other.evidence).value, "APPROVAL_WRONG_SCOPE"
        )
        req = operation()
        ref = self.approve(pilot, req)
        self.assertEqual(pilot.submit(req, ref).status.value, "SUCCEEDED")

    def test_revocation_race_agrees_with_journal_and_receiver(self):
        task_id = uuid.uuid4()
        pilot = self.pilot(task_id=task_id)
        peer = Pilot(pilot.database.parent, task_id=task_id)
        req = operation()
        ref = self.approve(pilot, req)
        barrier = Barrier(2)

        def revoke():
            barrier.wait(timeout=10)
            return peer.authority.revoke_task(authentication=peer.human.evidence)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(revoke)
            barrier.wait(timeout=10)
            delivery = pilot.submit(req, ref)
            self.assertEqual(future.result().value, "TASK_REVOKED")
        events = pilot.journal.read_events()
        kinds = [e.kind.value for e in events]
        if delivery.tool_invoked:
            self.assertEqual(delivery.status.value, "SUCCEEDED")
            self.assertLess(kinds.index("ADMISSION"), kinds.index("TASK_REVOKED"))
            self.assertEqual(
                events[kinds.index("ADMISSION")].task_ref,
                events[kinds.index("TASK_REVOKED")].task_ref,
            )
            self.assertEqual(len(pilot.records()), 1)
        else:
            self.assertEqual(delivery.approval_reason.value, "TASK_REVOKED")
            self.assertNotIn("ADMISSION", kinds)
            self.assertEqual(pilot.records(), [])

    def test_revocation_audit_failure_rolls_back(self):
        pilot = self.pilot()
        req = operation()
        ref = self.approve(pilot, req)
        with closing(sqlite3.connect(pilot.database.parent / "audit.sqlite3")) as db:
            db.execute("""CREATE TRIGGER refuse_revocation BEFORE INSERT ON audit_events
                        WHEN NEW.kind = 'TASK_REVOKED'
                        BEGIN SELECT RAISE(ABORT, 'fixture failure'); END""")
        self.assertEqual(
            pilot.authority.revoke_task(authentication=pilot.human.evidence).value,
            "APPROVAL_STORAGE_UNAVAILABLE",
        )
        self.assertEqual(pilot.submit(req, ref).status.value, "SUCCEEDED")

    def test_admitted_export_may_finish_after_revocation(self):
        task_id = uuid.uuid4()
        pilot = self.pilot(task_id=task_id)
        peer = Pilot(pilot.database.parent, task_id=task_id)
        req = operation()
        ref = self.approve(pilot, req)
        entered, release = Event(), Event()
        run = subprocess.run

        def pause_delivery(*args, **kwargs):
            entered.set()
            if not release.wait(10):
                raise TimeoutError
            return run(*args, **kwargs)

        with (
            patch("examples.export_pilot.subprocess.run", side_effect=pause_delivery),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            future = pool.submit(pilot.submit, req, ref)
            try:
                self.assertTrue(entered.wait(10))
                self.assertEqual(
                    peer.authority.revoke_task(authentication=peer.human.evidence).value,
                    "TASK_REVOKED",
                )
                snapshot = self.inspect(peer, task_id)
                self.assertEqual(list(snapshot["admitted_attempts"].values()), ["UNCERTAIN"])
                self.assertEqual(pilot.records(), [])
            finally:
                release.set()
            self.assertEqual(future.result().status.value, "SUCCEEDED")
        self.assertEqual(len(pilot.records()), 1)
        kinds = [e.kind.value for e in pilot.journal.read_events()]
        self.assertLess(kinds.index("ADMISSION"), kinds.index("TASK_REVOKED"))
        self.assertLess(kinds.index("TASK_REVOKED"), kinds.index("TOOL_SUCCEEDED"))
        report = self.inspect(peer, task_id)
        events = {entry["event"]: entry["sequence"] for entry in report["events"]}
        self.assertLess(events["ADMISSION"], report["revocation_sequence"])
        self.assertGreater(events["TOOL_SUCCEEDED"], report["revocation_sequence"])
        self.assertEqual(list(report["admitted_attempts"].values()), ["HANDLER_COMPLETED"])
