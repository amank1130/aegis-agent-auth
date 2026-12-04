import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis import ApprovalReview, ExecutionStatus, ReceiptCode
from examples import versioned_vault
from examples.document_vault import Vault


class VersionedVaultTests(unittest.TestCase):
    def exercise(self, *, retain=True, lose_ack=False):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        connector = versioned_vault.VersionedExport(directory, lose_ack=lose_ack)
        vault = Vault(directory, export_connector=connector)
        original = b"private design before review"
        approved_version = connector.publish("design", original)
        request = dict(
            request_id="approved-export",
            audience="vault",
            agent=vault.agent.identity.model_dump(),
            tool="export",
            tool_revision="v1",
            action="send",
            resource=dict(kind="document", identifier="design"),
            arguments=dict(document="design", version=approved_version, destination="review-room"),
        )

        def execute(reference=None):
            return vault.executor.execute(
                request, authentication=vault.agent.evidence, approval_reference=reference
            )

        pending = execute()
        ref = pending.approval_reference
        reviewer = vault.human.evidence
        review = vault.authority.review(ref, authentication=reviewer)
        self.assertIsInstance(review, ApprovalReview)
        self.assertEqual(review.request.arguments.to_dict(), request["arguments"])
        vault.authority.approve(ref, expected_binding=review.binding, authentication=reviewer)
        latest = connector.publish("design", b"replacement after approval", retain_previous=retain)
        self.assertNotEqual(latest, approved_version)
        self.assertEqual((directory / "design" / "current").read_text(), latest)
        result = execute(ref)
        self.assertFalse(execute(ref).tool_invoked)
        if not retain:
            self.assertEqual(result.status, ExecutionStatus.REJECTED)
            self.assertEqual(result.receipt_code, ReceiptCode.VERSION_UNAVAILABLE)
            self.assertFalse(connector.database.exists())
            return
        self.assertEqual(
            result.status,
            ExecutionStatus.OUTCOME_UNCERTAIN if lose_ack else ExecutionStatus.SUCCEEDED,
        )
        # Delivery worker exited. Reconcile from a fresh process with a read-only connection.
        before = connector.database.read_bytes()
        query = subprocess.run(
            [sys.executable, "-I", versioned_vault.__file__, "lookup", str(connector.database)],
            input=result.operation_id,
            text=True,
            capture_output=True,
            check=True,
            timeout=15,
        )
        self.assertEqual(json.loads(query.stdout), [["review-room", original.hex().upper()]])
        self.assertEqual(connector.database.read_bytes(), before)

    def test_retained_version(self):
        self.exercise()

    def test_unavailable_version(self):
        self.exercise(retain=False)

    def test_missing_ack_after_commit(self):
        self.exercise(lose_ack=True)
