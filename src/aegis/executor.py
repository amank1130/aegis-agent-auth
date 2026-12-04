"""Authorize, commit admission, invoke once, and record a sanitized outcome."""

from __future__ import annotations

import inspect
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from aegis.approval.binding import reference_hash
from aegis.approval.models import ApprovalCode, ApprovalState, ApprovalValidationError
from aegis.approval.service import ApprovalAuthority
from aegis.audit.events import AuditEvent, EventKind, OutcomeCode
from aegis.audit.journal import AuditReceipt, SQLiteAuditJournal
from aegis.audit.redaction import AuditRedactor
from aegis.errors import AuditPersistenceError, ToolOutcomeUnknown
from aegis.models import Decision, DecisionResult, ReasonCode
from aegis.policy.engine import PolicyEngine
from aegis.policy.schema import PolicyDocument
from aegis.receipts import ConnectorReceipt, ReceiptCode
from aegis.registry import ExecutableToolRegistry, IdentityVerifier


class ExecutionStatus(StrEnum):
    BLOCKED = "BLOCKED"
    SUCCEEDED = "SUCCEEDED"
    QUEUED = "QUEUED"
    REJECTED = "REJECTED"
    TOOL_FAILED = "TOOL_FAILED"
    OUTCOME_UNCERTAIN = "OUTCOME_UNCERTAIN"


class ExecutionReason(StrEnum):
    AUTHORIZATION_BLOCKED = "AUTHORIZATION_BLOCKED"
    AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"
    RECEIVER_CONFIRMED = "RECEIVER_CONFIRMED"
    RECEIVER_QUEUED = "RECEIVER_QUEUED"
    RECEIVER_REJECTED = "RECEIVER_REJECTED"
    COMPLETED = "COMPLETED"
    TOOL_EXCEPTION = "TOOL_EXCEPTION"
    UNSUPPORTED_TOOL_RESULT = "UNSUPPORTED_TOOL_RESULT"
    ACKNOWLEDGMENT_MISSING = "ACKNOWLEDGMENT_MISSING"
    OUTCOME_AUDIT_FAILED = "OUTCOME_AUDIT_FAILED"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    APPROVAL_PENDING = "APPROVAL_PENDING"
    INVALID_APPROVAL = "INVALID_APPROVAL"


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    attempt_id: str
    status: ExecutionStatus
    reason: ExecutionReason
    authorization: DecisionResult
    output: object = field(default=None, repr=False)
    approval_reference: str | None = field(default=None, repr=False)
    approval_reason: ApprovalCode | None = None
    approval_used: bool = False
    operation_id: str | None = field(default=None, repr=False)
    receipt_ref: str | None = None
    receipt_code: ReceiptCode | None = None

    @property
    def tool_invoked(self) -> bool:
        return self.status is not ExecutionStatus.BLOCKED


class GuardedExecutor:
    """Only host-configured bindings may execute. No caller decision is accepted.

    Each execute call is a fresh attempt, not an idempotent retry. Tool failures,
    uncertain outcomes, and interrupted calls must never be automatically retried.
    """

    def __init__(
        self,
        policy: PolicyDocument,
        *,
        registry: ExecutableToolRegistry,
        journal: SQLiteAuditJournal,
        audience: str,
        identity_verifier: IdentityVerifier | None = None,
        approval_authority: ApprovalAuthority | None = None,
    ) -> None:
        if type(registry) is not ExecutableToolRegistry:
            raise ValueError("EXECUTABLE_REGISTRY_REQUIRED")
        if type(journal) is not SQLiteAuditJournal:
            raise ValueError("DURABLE_SQLITE_JOURNAL_REQUIRED")
        if approval_authority is not None and (
            type(approval_authority) is not ApprovalAuthority
            or approval_authority._journal is not journal
            or approval_authority._audience != audience
        ):
            raise ValueError("APPROVAL_AUTHORITY_CONFIGURATION_MISMATCH")
        self._engine = PolicyEngine(
            policy,
            registry=registry.contracts,
            audience=audience,
            identity_verifier=identity_verifier,
        )
        self._registry = registry
        self._journal = journal
        self._authority = approval_authority
        self._redactor = (
            approval_authority._redactor if approval_authority is not None else AuditRedactor()
        )
        self._policy_ref = self._redactor.reference(
            "policy", self._engine._policy.model_dump(mode="json")
        )

    def _persist(self, event: AuditEvent) -> None:
        receipt = self._journal.append(event)
        self._validate_receipt(event, receipt)

    @staticmethod
    def _validate_receipt(event: AuditEvent, receipt: AuditReceipt) -> None:
        if (
            type(receipt) is not AuditReceipt
            or receipt.event_id != event.event_id
            or receipt.attempt_id != event.attempt_id
            or receipt.sequence < 1
        ):
            raise AuditPersistenceError()

    def execute(
        self,
        request: object,
        *,
        authentication: object = None,
        approval_reference: object = None,
    ) -> ExecutionResult:
        attempt_id = uuid.uuid4().hex
        denied = DecisionResult(decision=Decision.DENY, reason=ReasonCode.INTERNAL_ERROR)
        decision = denied
        approval_used = False
        try:
            evaluated = self._engine._authorize(request, authentication=authentication)
            decision = DecisionResult.model_validate(evaluated.decision, strict=True)
            task = self._authority._task if self._authority is not None else None
            if task is not None and decision.decision is not Decision.DENY:
                if evaluated.request is None or evaluated.request.agent.scope != task.scope:
                    decision = DecisionResult(
                        decision=Decision.DENY, reason=ReasonCode.WRONG_TASK_SCOPE
                    )
                elif decision.decision is Decision.ALLOW:
                    decision = DecisionResult(
                        decision=Decision.DENY, reason=ReasonCode.TASK_REQUIRES_APPROVAL
                    )
            references = self._redactor.request_references(evaluated.request)
            rule_refs = tuple(
                self._redactor.reference("rule", name) for name in decision.matched_rule_ids
            )
            execution_decision = decision.decision
            approval_ref: str | None = None

            def event(
                kind: EventKind,
                reason: ReasonCode | OutcomeCode | ApprovalCode,
                *,
                receipt_ref: str | None = None,
            ) -> AuditEvent:
                return AuditEvent(
                    event_id=uuid.uuid4().hex,
                    occurred_at=datetime.now(UTC).isoformat(timespec="microseconds"),
                    kind=kind,
                    reason=reason,
                    attempt_id=attempt_id,
                    decision=execution_decision,
                    policy_ref=self._policy_ref,
                    rule_refs=rule_refs,
                    task_ref=self._authority._task_ref if self._authority else None,
                    request_ref=references.get("request_ref"),
                    principal_ref=references.get("principal_ref"),
                    scope_ref=references.get("scope_ref"),
                    tool_ref=references.get("tool_ref"),
                    resource_ref=references.get("resource_ref"),
                    approval_ref=approval_ref,
                    receipt_ref=receipt_ref,
                )

            if decision.decision is Decision.DENY or (
                decision.decision is Decision.REQUIRE_APPROVAL
                and self._authority is None
                and approval_reference is None
            ):
                try:
                    self._persist(event(EventKind.AUTHORIZATION_BLOCKED, decision.reason))
                except Exception:
                    return ExecutionResult(
                        attempt_id,
                        ExecutionStatus.BLOCKED,
                        ExecutionReason.AUDIT_UNAVAILABLE,
                        decision,
                    )
                return ExecutionResult(
                    attempt_id,
                    ExecutionStatus.BLOCKED,
                    ExecutionReason.AUTHORIZATION_BLOCKED,
                    decision,
                )
            context = evaluated.request
            if context is None:
                raise ValueError
            binding = self._registry._binding(context.tool)
            if approval_reference is not None:
                try:
                    if self._authority is None:
                        raise ApprovalValidationError(ApprovalCode.NOT_CONFIGURED)
                    if decision.decision is not Decision.REQUIRE_APPROVAL:
                        raise ApprovalValidationError(ApprovalCode.POLICY_CHANGED)
                    hashed = reference_hash(approval_reference)
                    approval_ref = self._redactor.reference("approval", hashed)
                    execution_decision = Decision.ALLOW
                    admission = event(EventKind.ADMISSION, ApprovalCode.VALIDATED)
                    receipt = self._authority._consume(
                        approval_reference,
                        context,
                        self._engine._policy,
                        admission,
                    )
                    self._validate_receipt(admission, receipt)
                    approval_used = True
                except ApprovalValidationError as error:
                    execution_decision = (
                        decision.decision
                        if decision.decision is not Decision.ALLOW
                        else Decision.DENY
                    )
                    try:
                        self._persist(event(EventKind.AUTHORIZATION_BLOCKED, error.code))
                    except Exception:
                        return ExecutionResult(
                            attempt_id,
                            ExecutionStatus.BLOCKED,
                            ExecutionReason.AUDIT_UNAVAILABLE,
                            decision,
                            approval_reason=ApprovalCode.STORAGE_UNAVAILABLE,
                        )
                    return ExecutionResult(
                        attempt_id,
                        ExecutionStatus.BLOCKED,
                        ExecutionReason.INVALID_APPROVAL,
                        decision,
                        approval_reason=error.code,
                    )
                except Exception:
                    return ExecutionResult(
                        attempt_id,
                        ExecutionStatus.BLOCKED,
                        ExecutionReason.AUDIT_UNAVAILABLE,
                        decision,
                        approval_reason=ApprovalCode.STORAGE_UNAVAILABLE,
                    )
            elif decision.decision is Decision.REQUIRE_APPROVAL:
                assert self._authority is not None
                try:
                    pending = self._authority._create(
                        context, self._engine._policy, decision, attempt_id
                    )
                except Exception:
                    return ExecutionResult(
                        attempt_id,
                        ExecutionStatus.BLOCKED,
                        ExecutionReason.AUDIT_UNAVAILABLE,
                        decision,
                        approval_reason=ApprovalCode.STORAGE_UNAVAILABLE,
                    )
                return ExecutionResult(
                    attempt_id,
                    ExecutionStatus.BLOCKED,
                    ExecutionReason.APPROVAL_PENDING
                    if pending.result.state is ApprovalState.PENDING
                    else ExecutionReason.INVALID_APPROVAL,
                    decision,
                    approval_reference=pending.reference,
                    approval_reason=pending.result.reason,
                )
            # Commit must return successfully before touching the implementation.
            else:
                try:
                    self._persist(event(EventKind.ADMISSION, ReasonCode.EXPLICIT_ALLOW))
                except Exception:
                    return ExecutionResult(
                        attempt_id,
                        ExecutionStatus.BLOCKED,
                        ExecutionReason.AUDIT_UNAVAILABLE,
                        decision,
                    )
        except Exception:
            # Even an unforeseen preparation/authorizer failure gets a minimal
            # denial record when storage is healthy. Never include partial inputs.
            try:
                self._persist(
                    AuditEvent(
                        event_id=uuid.uuid4().hex,
                        attempt_id=attempt_id,
                        occurred_at=datetime.now(UTC).isoformat(timespec="microseconds"),
                        kind=EventKind.AUTHORIZATION_BLOCKED,
                        decision=Decision.DENY,
                        reason=ReasonCode.INTERNAL_ERROR,
                        policy_ref=self._policy_ref,
                    )
                )
            except Exception:
                return ExecutionResult(
                    attempt_id, ExecutionStatus.BLOCKED, ExecutionReason.AUDIT_UNAVAILABLE, denied
                )
            return ExecutionResult(
                attempt_id, ExecutionStatus.BLOCKED, ExecutionReason.INTERNAL_ERROR, denied
            )

        operation_id = context.request_id if binding.require_receipt else None
        receipt_ref = None
        receipt_code = None
        output: object = None
        try:
            output = binding.implementation(context)
            if (
                inspect.isawaitable(output)
                or inspect.isgenerator(output)
                or inspect.isasyncgen(output)
            ):
                if inspect.iscoroutine(output):
                    output.close()
                output = None
                if binding.require_receipt:
                    raise ToolOutcomeUnknown
                status = ExecutionStatus.TOOL_FAILED
                reason = ExecutionReason.UNSUPPORTED_TOOL_RESULT
                kind, outcome = EventKind.TOOL_FAILED, OutcomeCode.UNSUPPORTED_TOOL_RESULT
            elif binding.require_receipt:
                if type(output) is not ConnectorReceipt:
                    raise ToolOutcomeUnknown
                evidence = ConnectorReceipt.model_validate(output)
                output = None
                if evidence.operation_id != operation_id:
                    raise ToolOutcomeUnknown
                receipt_code = evidence.code
                if evidence.provider_reference is not None:
                    receipt_ref = self._redactor.reference(
                        "receiver-receipt", [operation_id, evidence.provider_reference]
                    )
                if evidence.code is ReceiptCode.QUEUED:
                    status, reason = ExecutionStatus.QUEUED, ExecutionReason.RECEIVER_QUEUED
                    kind, outcome = EventKind.TOOL_SUCCEEDED, OutcomeCode.RECEIVER_QUEUED
                elif evidence.code in {ReceiptCode.CONFIRMED, ReceiptCode.ALREADY_CONFIRMED}:
                    status, reason = ExecutionStatus.SUCCEEDED, ExecutionReason.RECEIVER_CONFIRMED
                    kind, outcome = EventKind.TOOL_SUCCEEDED, OutcomeCode.RECEIVER_CONFIRMED
                else:
                    status, reason = ExecutionStatus.REJECTED, ExecutionReason.RECEIVER_REJECTED
                    kind, outcome = EventKind.TOOL_FAILED, OutcomeCode.RECEIVER_REJECTED
            else:
                status, reason = ExecutionStatus.SUCCEEDED, ExecutionReason.COMPLETED
                kind, outcome = EventKind.TOOL_SUCCEEDED, OutcomeCode.COMPLETED
        except ToolOutcomeUnknown:
            output = None
            status = ExecutionStatus.OUTCOME_UNCERTAIN
            reason = ExecutionReason.ACKNOWLEDGMENT_MISSING
            kind, outcome = EventKind.TOOL_FAILED, OutcomeCode.ACKNOWLEDGMENT_MISSING
        except Exception:
            output = None
            if binding.require_receipt:
                receipt_ref = receipt_code = None
                status, reason = (
                    ExecutionStatus.OUTCOME_UNCERTAIN,
                    ExecutionReason.ACKNOWLEDGMENT_MISSING,
                )
                kind, outcome = EventKind.TOOL_FAILED, OutcomeCode.ACKNOWLEDGMENT_MISSING
            else:
                status, reason = ExecutionStatus.TOOL_FAILED, ExecutionReason.TOOL_EXCEPTION
                kind, outcome = EventKind.TOOL_FAILED, OutcomeCode.TOOL_EXCEPTION
        except BaseException:
            # Preserve cancellation/termination semantics; admission remains durable
            # even when an interruption outcome cannot be persisted.
            try:
                self._persist(event(EventKind.TOOL_INTERRUPTED, OutcomeCode.TOOL_INTERRUPTED))
            except Exception:
                pass
            raise
        try:
            terminal = event(kind, outcome, receipt_ref=receipt_ref)
            self._persist(terminal)
        except Exception:
            # The tool has already been entered. Suppress output and never retry.
            return ExecutionResult(
                attempt_id,
                ExecutionStatus.OUTCOME_UNCERTAIN,
                ExecutionReason.OUTCOME_AUDIT_FAILED,
                decision,
                approval_used=approval_used,
                operation_id=operation_id,
            )
        return ExecutionResult(
            attempt_id,
            status,
            reason,
            decision,
            output,
            approval_used=approval_used,
            operation_id=operation_id,
            receipt_ref=receipt_ref,
            receipt_code=receipt_code,
        )
