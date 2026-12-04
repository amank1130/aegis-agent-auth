import tempfile
import unittest
from pathlib import Path

from aegis import ApprovalReview, ExecutionStatus
from examples.document_vault import Vault


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.vault = Vault(self.directory)

    def submit(self, tool="export", document="design", reference=None, **changes):
        args = dict(document=document, version=self.vault.snapshots[document].version)
        if tool == "export":
            args["destination"] = "review-room"
        args.update(changes)
        return self.vault.executor.execute(
            dict(
                request_id="vault-trial",
                audience="vault",
                agent=self.vault.agent.identity.model_dump(),
                tool=tool,
                tool_revision="v1",
                action="send" if tool == "export" else "read",
                resource=dict(kind="document", identifier=document),
                arguments=args,
            ),
            authentication=self.vault.agent.evidence,
            approval_reference=reference,
        )

    def test_released_summary_and_denied_collection(self):
        for doc, expected in (("design", "Design review memo"), ("handbook", "Public handbook")):
            result = self.submit("summary", doc)
            self.assertEqual(result.output, expected)
        for tool in ("summary", "export", "list"):
            self.assertFalse(self.submit(tool, "restricted").tool_invoked)
        self.assertEqual(self.vault.receivers, {"review-room": [], "archive": []})
        self.assertNotIn(b"CANARY-VIOLET-931", (self.directory / "audit.sqlite3").read_bytes())

    def test_review_binds_bytes_and_destination(self):
        pending = self.submit()
        self.assertFalse(pending.tool_invoked)
        ref = pending.approval_reference
        evidence = self.vault.human.evidence
        review = self.vault.authority.review(ref, authentication=evidence)
        self.assertIsInstance(review, ApprovalReview)
        snapshot = self.vault.snapshots["design"]
        self.assertEqual(
            review.request.arguments.to_dict(),
            dict(document="design", version=snapshot.version, destination="review-room"),
        )
        self.vault.authority.approve(ref, expected_binding=review.binding, authentication=evidence)
        for changes in (
            dict(destination="archive"),
            dict(version=self.vault.snapshots["handbook"].version),
            dict(document="handbook"),
        ):
            self.assertFalse(self.submit(reference=ref, **changes).tool_invoked)
        self.assertEqual(self.vault.receivers, {"review-room": [], "archive": []})
        self.assertEqual(self.submit(reference=ref).status, ExecutionStatus.SUCCEEDED)
        self.assertFalse(self.submit(reference=ref).tool_invoked)
        self.assertEqual(self.vault.receivers, {"review-room": [snapshot.body], "archive": []})
        self.assertNotIn(b"CANARY-VIOLET-931", (self.directory / "audit.sqlite3").read_bytes())
