from __future__ import annotations

import sqlite3
from contextlib import closing
from typing import Any

from aegis import (
    ApprovalAuthority,
    ApprovalReview,
    ApprovalState,
    ApproverIdentity,
    ExecutionStatus,
    GuardedExecutor,
)
from aegis.approval.binding import reference_hash
from tests.audit_support import AuditTestCase
from tests.support import AUTHENTICATION, request, rule

OPERATOR_AUTH = object()
OPERATOR = ApproverIdentity(approver_id="human-reviewer", scope="demo")


class HumanVerifier:
    def verify(self, authentication: object) -> ApproverIdentity | None:
        return OPERATOR if authentication is OPERATOR_AUTH else None


class ApprovalTestCase(AuditTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.authority = self.new_authority()

    def new_authority(self, **updates: Any) -> ApprovalAuthority:
        fields = dict(
            journal=self.journal,
            audience="test-host",
            approver_verifier=HumanVerifier(),
            allowed_approvers=frozenset({OPERATOR}),
        )
        fields.update(updates)
        return ApprovalAuthority(**fields)

    def executor(self, *rules: dict[str, Any], **kwargs: Any) -> GuardedExecutor:
        kwargs.setdefault("approval_authority", self.authority)
        return super().executor(*(rules or (rule("REQUIRE_APPROVAL"),)), **kwargs)

    def pending(self, evaluator: GuardedExecutor | None = None, value: object = None) -> str:
        result = (evaluator or self.executor()).execute(
            request() if value is None else value,
            authentication=AUTHENTICATION,
        )
        self.assertEqual(result.status, ExecutionStatus.BLOCKED)
        self.assertIsInstance(result.approval_reference, str)
        assert result.approval_reference is not None
        return result.approval_reference

    def review(self, reference: str) -> ApprovalReview:
        result = self.authority.review(reference, authentication=OPERATOR_AUTH)
        self.assertIsInstance(result, ApprovalReview)
        assert isinstance(result, ApprovalReview)
        return result

    def grant(self, reference: str) -> ApprovalReview:
        review = self.review(reference)
        result = self.authority.approve(
            reference,
            expected_binding=review.binding,
            authentication=OPERATOR_AUTH,
        )
        self.assertEqual(result.state, ApprovalState.APPROVED)
        return review

    def stored_state(self, reference: str) -> str:
        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute(
                "SELECT state FROM approvals WHERE reference_hash=?",
                (reference_hash(reference),),
            ).fetchone()
        assert row is not None
        return str(row[0])
