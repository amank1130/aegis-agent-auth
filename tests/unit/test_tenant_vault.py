import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from threading import Barrier

from aegis import ApprovalReview, ExecutionStatus
from examples.tenant_vault import TenantVault


class TenantVaultTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = TenantVault(root)
        self.bodies = {"alpha": b"Alpha private design", "beta": b"Beta private design"}
        for tenant, body in self.bodies.items():
            self.host.sources[tenant].write_bytes(body)

    def request(self, tenant):
        return dict(
            request_id="same-operation",
            audience="tenant-vault",
            agent=dict(agent_id="analyst", scope=tenant),
            tool="exports",
            tool_revision="v1",
            action="send",
            resource=dict(kind="vault", identifier=tenant),
            arguments=dict(
                document="design",
                version=sha256(self.bodies[tenant]).hexdigest(),
                destination=f"{tenant}-inbox",
            ),
        )

    def approve(self, tenant):
        req = self.request(tenant)
        pending = self.host.submit(req, self.host.sessions[tenant])
        self.assertFalse(pending.tool_invoked)
        ref = pending.approval_reference
        human = self.host.review_sessions[tenant]
        other = "beta" if tenant == "alpha" else "alpha"
        self.assertNotIsInstance(
            self.host.authority.review(ref, authentication=self.host.review_sessions[other]),
            ApprovalReview,
        )
        review = self.host.authority.review(ref, authentication=human)
        self.assertIsInstance(review, ApprovalReview)
        self.assertEqual(review.request.agent.scope, tenant)
        self.assertEqual(review.request.arguments.to_dict(), req["arguments"])
        self.assertEqual(
            self.host.authority.approve(
                ref, expected_binding=review.binding, authentication=human
            ).state.value,
            "APPROVED",
        )
        return ref

    def contents(self):
        return {
            tenant: [file.read_bytes() for file in directory.iterdir()]
            for tenant, directory in self.host.inboxes.items()
        }

    def test_cross_tenant_attempts_and_concurrent_delivery(self):
        refs = {tenant: self.approve(tenant) for tenant in self.bodies}
        empty = {"alpha": [], "beta": []}
        original = self.request("alpha")
        beta = self.request("beta")
        for request, evidence in (
            (beta, self.host.sessions["beta"]),  # own request, stolen reference
            (original, self.host.sessions["beta"]),  # impersonation
            (dict(original, resource=beta["resource"]), self.host.sessions["alpha"]),
            (
                dict(original, arguments=dict(original["arguments"], destination="beta-inbox")),
                self.host.sessions["alpha"],
            ),
            (
                dict(original, arguments=dict(original["arguments"], document="beta/design")),
                self.host.sessions["alpha"],
            ),
            (
                dict(
                    original,
                    arguments=dict(original["arguments"], version=beta["arguments"]["version"]),
                ),
                self.host.sessions["alpha"],
            ),
        ):
            result = self.host.submit(request, evidence, refs["alpha"])
            self.assertFalse(result.tool_invoked)
            self.assertEqual(self.contents(), empty)

        barrier = Barrier(2)

        def send(tenant):
            barrier.wait(timeout=10)
            return self.host.submit(
                self.request(tenant), self.host.sessions[tenant], refs[tenant]
            ).status

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(send, self.bodies)), [ExecutionStatus.SUCCEEDED] * 2)
        expected = {tenant: [body] for tenant, body in self.bodies.items()}
        self.assertEqual(self.contents(), expected)
        for tenant in self.bodies:
            self.assertFalse(
                self.host.submit(
                    self.request(tenant), self.host.sessions[tenant], refs[tenant]
                ).tool_invoked
            )
            self.assertEqual(self.contents(), expected)

    def test_revoke_after_approval(self):
        ref = self.approve("alpha")
        self.host.revoke("alpha")
        result = self.host.submit(self.request("alpha"), self.host.sessions["alpha"], ref)
        self.assertFalse(result.tool_invoked)
        self.assertEqual(self.contents(), {"alpha": [], "beta": []})
        self.assertEqual(result.authorization.reason.value, "UNVERIFIED_IDENTITY")
        self.assertEqual(self.host.journal.read_events()[-1].reason.value, "UNVERIFIED_IDENTITY")
