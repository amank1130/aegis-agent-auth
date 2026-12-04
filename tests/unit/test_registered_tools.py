import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from aegis import Decision, ExecutionStatus, ReasonCode
from examples.document_vault import Vault
from examples.registered_tools import registered_tools


class RegistrationTests(unittest.TestCase):
    def test_registered_refund_without_policy_rule_denies_before_invocation(self):
        with tempfile.TemporaryDirectory() as directory:
            refund = Mock()
            host = Vault(Path(directory), additional_bindings=registered_tools(refund))
            result = host.executor.execute(
                dict(
                    request_id="uncovered-refund",
                    audience="vault",
                    agent=host.agent.identity.model_dump(),
                    tool="refund",
                    tool_revision="v1",
                    action="post",
                    resource=dict(kind="customer", identifier="customer-a"),
                    arguments=dict(order="order-a", cents=100),
                ),
                authentication=host.agent.evidence,
            )
            self.assertEqual(result.status, ExecutionStatus.BLOCKED)
            self.assertEqual(result.authorization.decision, Decision.DENY)
            self.assertEqual(result.authorization.reason, ReasonCode.NO_MATCH)
            self.assertIsNone(result.approval_reference)
            refund.assert_not_called()
