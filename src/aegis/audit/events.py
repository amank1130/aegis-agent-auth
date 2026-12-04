"""Closed security-event schema. No free text or arbitrary metadata is accepted."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field, model_validator

from aegis.approval.models import ApprovalCode
from aegis.models import Decision, ReasonCode, StrictModel

EventID = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
Reference = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class EventKind(StrEnum):
    TASK_REVOKED = "TASK_REVOKED"
    AUTHORIZATION_BLOCKED = "AUTHORIZATION_BLOCKED"
    ADMISSION = "ADMISSION"
    TOOL_SUCCEEDED = "TOOL_SUCCEEDED"
    TOOL_FAILED = "TOOL_FAILED"
    TOOL_INTERRUPTED = "TOOL_INTERRUPTED"
    APPROVAL_PENDING = "APPROVAL_PENDING"
    APPROVAL_APPROVED = "APPROVAL_APPROVED"
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    APPROVAL_CANCELLED = "APPROVAL_CANCELLED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_CONSUMED = "APPROVAL_CONSUMED"


class OutcomeCode(StrEnum):
    RECEIVER_CONFIRMED = "RECEIVER_CONFIRMED"
    RECEIVER_REJECTED = "RECEIVER_REJECTED"
    RECEIVER_QUEUED = "RECEIVER_QUEUED"
    ACKNOWLEDGMENT_MISSING = "ACKNOWLEDGMENT_MISSING"
    COMPLETED = "COMPLETED"
    TOOL_EXCEPTION = "TOOL_EXCEPTION"
    TOOL_INTERRUPTED = "TOOL_INTERRUPTED"
    UNSUPPORTED_TOOL_RESULT = "UNSUPPORTED_TOOL_RESULT"


class AuditEvent(StrictModel):
    schema_version: Literal[1] = 1
    event_id: EventID
    attempt_id: EventID
    occurred_at: Annotated[str, Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00$")]
    kind: EventKind
    decision: Decision
    reason: ReasonCode | OutcomeCode | ApprovalCode
    request_ref: Reference | None = None
    principal_ref: Reference | None = None
    scope_ref: Reference | None = None
    tool_ref: Reference | None = None
    resource_ref: Reference | None = None
    policy_ref: Reference
    rule_refs: tuple[Reference, ...] = Field(default=(), max_length=256)
    receipt_ref: Reference | None = None
    task_ref: Reference | None = None
    approval_ref: Reference | None = None
    approver_ref: Reference | None = None

    @model_validator(mode="after")
    def check_transition(self) -> AuditEvent:
        if (self.receipt_ref is not None) != (
            self.reason in {OutcomeCode.RECEIVER_QUEUED, OutcomeCode.RECEIVER_CONFIRMED}
        ):
            raise ValueError("INVALID_RECEIPT_REFERENCE")
        if self.kind is EventKind.AUTHORIZATION_BLOCKED:
            if self.decision is Decision.ALLOW or not isinstance(
                self.reason, (ReasonCode, ApprovalCode)
            ):
                raise ValueError("INVALID_BLOCKED_EVENT")
            if self.decision is Decision.REQUIRE_APPROVAL:
                if self.reason is not ReasonCode.APPROVAL_REQUIRED and not isinstance(
                    self.reason, ApprovalCode
                ):
                    raise ValueError("INVALID_BLOCKED_EVENT")
            elif self.reason in {ReasonCode.EXPLICIT_ALLOW, ReasonCode.APPROVAL_REQUIRED}:
                raise ValueError("INVALID_BLOCKED_EVENT")
        elif self.kind is EventKind.TASK_REVOKED:
            if (
                self.decision is not Decision.DENY
                or self.reason is not ApprovalCode.TASK_REVOKED
                or self.task_ref is None
                or self.approver_ref is None
            ):
                raise ValueError("INVALID_TASK_REVOCATION")
        elif self.kind is EventKind.ADMISSION:
            if self.decision is not Decision.ALLOW or self.reason not in {
                ReasonCode.EXPLICIT_ALLOW,
                ApprovalCode.VALIDATED,
            }:
                raise ValueError("INVALID_ADMISSION_EVENT")
            if self.reason is ApprovalCode.VALIDATED and self.approval_ref is None:
                raise ValueError("APPROVED_ADMISSION_REQUIRES_APPROVAL")
            if any(
                value is None
                for value in (
                    self.request_ref,
                    self.principal_ref,
                    self.scope_ref,
                    self.tool_ref,
                    self.resource_ref,
                )
            ):
                raise ValueError("ADMISSION_REQUIRES_REQUEST_REFERENCES")
        elif self.kind.name.startswith("APPROVAL_"):
            expected_approval = {
                EventKind.APPROVAL_PENDING: ApprovalCode.PENDING,
                EventKind.APPROVAL_APPROVED: ApprovalCode.APPROVED,
                EventKind.APPROVAL_REJECTED: ApprovalCode.REJECTED,
                EventKind.APPROVAL_CANCELLED: ApprovalCode.CANCELLED,
                EventKind.APPROVAL_EXPIRED: ApprovalCode.EXPIRED,
                EventKind.APPROVAL_CONSUMED: ApprovalCode.CONSUMED,
            }
            expected_decision = (
                Decision.ALLOW
                if self.kind is EventKind.APPROVAL_CONSUMED
                else Decision.REQUIRE_APPROVAL
            )
            if (
                self.reason is not expected_approval[self.kind]
                or self.decision is not expected_decision
            ):
                raise ValueError("INVALID_APPROVAL_EVENT")
            if self.approval_ref is None:
                raise ValueError("APPROVAL_REFERENCE_REQUIRED")
            if (
                self.kind
                in {
                    EventKind.APPROVAL_APPROVED,
                    EventKind.APPROVAL_REJECTED,
                    EventKind.APPROVAL_CANCELLED,
                }
                and self.approver_ref is None
            ):
                raise ValueError("APPROVER_REFERENCE_REQUIRED")
        else:
            expected = {
                EventKind.TOOL_SUCCEEDED: {
                    OutcomeCode.COMPLETED,
                    OutcomeCode.RECEIVER_QUEUED,
                    OutcomeCode.RECEIVER_CONFIRMED,
                },
                EventKind.TOOL_FAILED: {
                    OutcomeCode.TOOL_EXCEPTION,
                    OutcomeCode.RECEIVER_REJECTED,
                    OutcomeCode.ACKNOWLEDGMENT_MISSING,
                    OutcomeCode.UNSUPPORTED_TOOL_RESULT,
                },
                EventKind.TOOL_INTERRUPTED: {OutcomeCode.TOOL_INTERRUPTED},
            }
            if self.decision is not Decision.ALLOW or self.reason not in expected[self.kind]:
                raise ValueError("INVALID_OUTCOME_EVENT")
        return self
