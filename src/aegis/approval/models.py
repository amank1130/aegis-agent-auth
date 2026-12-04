"""Trusted approval contracts; agent-provided text is never approval evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from pydantic import Field

from aegis.models import AuthorizationContext, Identifier, StrictModel


class TaskBudget(StrictModel):
    """Trusted host configuration. Reuse the task UUID when reopening its journal."""

    task_id: UUID
    scope: Identifier
    limit: int = Field(ge=1, le=1_000_000)


class ApproverIdentity(StrictModel):
    approver_id: Identifier
    scope: Identifier


class ApproverVerifier(Protocol):
    def verify(self, authentication: object) -> ApproverIdentity | None:
        """Authenticate independent host evidence for an authorized human approver."""
        ...


class ApprovalState(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"
    INVALID = "INVALID"


class ApprovalCode(StrEnum):
    PENDING = "APPROVAL_PENDING"
    APPROVED = "APPROVAL_APPROVED"
    REJECTED = "APPROVAL_REJECTED"
    CANCELLED = "APPROVAL_CANCELLED"
    EXPIRED = "APPROVAL_EXPIRED"
    CONSUMED = "APPROVAL_CONSUMED"
    VALIDATED = "APPROVAL_VALIDATED"
    UNKNOWN = "APPROVAL_UNKNOWN"
    INVALID_REFERENCE = "APPROVAL_INVALID_REFERENCE"
    BINDING_MISMATCH = "APPROVAL_BINDING_MISMATCH"
    UNVERIFIED_APPROVER = "UNVERIFIED_APPROVER"
    UNAUTHORIZED_APPROVER = "UNAUTHORIZED_APPROVER"
    WRONG_SCOPE = "APPROVAL_WRONG_SCOPE"
    NOT_CONFIGURED = "APPROVAL_NOT_CONFIGURED"
    POLICY_CHANGED = "APPROVAL_POLICY_CHANGED"
    TASK_REVOKED = "TASK_REVOKED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    CAPACITY = "APPROVAL_CAPACITY"
    INVALID_TRANSITION = "APPROVAL_INVALID_TRANSITION"
    STORAGE_UNAVAILABLE = "APPROVAL_STORAGE_UNAVAILABLE"
    INTERNAL_ERROR = "APPROVAL_INTERNAL_ERROR"


@dataclass(frozen=True, slots=True)
class ApprovalResult:
    state: ApprovalState
    reason: ApprovalCode


@dataclass(frozen=True, slots=True)
class ApprovalReview:
    state: ApprovalState
    binding: str
    policy_digest: str
    expires_at_ns: int
    request: AuthorizationContext = field(repr=False)
    task: TaskBudget | None = None


@dataclass(frozen=True, slots=True)
class PendingApproval:
    result: ApprovalResult
    reference: str | None = field(default=None, repr=False)


class ApprovalValidationError(ValueError):
    def __init__(self, code: ApprovalCode) -> None:
        self.code = code
        super().__init__(code.value)
