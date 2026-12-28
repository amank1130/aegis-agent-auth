"""Independent host approval authority with transactional lifecycle transitions."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from pydantic import TypeAdapter

from aegis.approval.binding import policy_digest, reference_hash, request_binding
from aegis.approval.models import (
    ApprovalCode,
    ApprovalResult,
    ApprovalReview,
    ApprovalState,
    ApprovalValidationError,
    ApproverIdentity,
    ApproverVerifier,
    PendingApproval,
    TaskBudget,
)
from aegis.audit.events import AuditEvent, EventKind
from aegis.audit.inspect import task_reference
from aegis.audit.journal import AuditReceipt, SQLiteAuditJournal
from aegis.audit.redaction import AuditRedactor
from aegis.errors import AuditPersistenceError
from aegis.models import AuthorizationContext, Decision, DecisionResult, Identifier
from aegis.policy.schema import PolicyDocument

_ACTIVE = {ApprovalState.PENDING, ApprovalState.APPROVED}
_STATE_CODES = {
    ApprovalState.PENDING: ApprovalCode.PENDING,
    ApprovalState.APPROVED: ApprovalCode.APPROVED,
    ApprovalState.REJECTED: ApprovalCode.REJECTED,
    ApprovalState.CANCELLED: ApprovalCode.CANCELLED,
    ApprovalState.EXPIRED: ApprovalCode.EXPIRED,
    ApprovalState.CONSUMED: ApprovalCode.CONSUMED,
}


@dataclass(frozen=True, slots=True)
class _Pending:
    request: AuthorizationContext
    binding: str
    policy_digest: str
    policy_ref: str
    rule_refs: tuple[str, ...]
    expires_at_ns: int
    deadline_ns: int
    approver_ref: str | None = None


@dataclass(frozen=True, slots=True)
class _Stored:
    binding: str
    scope_hash: str
    state: ApprovalState
    expires_at_ns: int
    approver_ref: str | None


class ApprovalAuthority:
    """Keep this object and its verifier outside the agent's accessible surface.

    Snapshots/keys live in memory; restart invalidates outstanding references.
    SQLite contains only hashes, state, generated IDs, and expiry metadata.
    """

    def __init__(
        self,
        *,
        journal: SQLiteAuditJournal,
        audience: str,
        approver_verifier: ApproverVerifier,
        allowed_approvers: frozenset[ApproverIdentity],
        ttl_seconds: int = 300,
        max_pending: int = 1024,
        task: TaskBudget | None = None,
    ) -> None:
        if type(journal) is not SQLiteAuditJournal:
            raise ValueError("DURABLE_SQLITE_JOURNAL_REQUIRED")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise ValueError("INVALID_APPROVAL_TTL")
        if type(max_pending) is not int or not 1 <= max_pending <= 4096:
            raise ValueError("INVALID_APPROVAL_CAPACITY")
        if type(allowed_approvers) is not frozenset or not 1 <= len(allowed_approvers) <= 64:
            raise ValueError("EXPLICIT_APPROVER_ALLOWLIST_REQUIRED")
        self._allowed = frozenset(
            ApproverIdentity.model_validate(value) for value in allowed_approvers
        )
        self._audience = TypeAdapter(Identifier).validate_python(audience, strict=True)
        self._journal = journal
        self._verifier = approver_verifier
        self._ttl_ns = ttl_seconds * 1_000_000_000
        self._capacity = max_pending
        self._namespace = uuid.uuid4().hex
        self._task = TaskBudget.model_validate(task) if task is not None else None
        self._task_ref: str | None = None
        if self._task is not None:
            self._task_ref = task_reference(self._task.task_id)
            task_key = self._task.task_id.hex
            configuration = hashlib.sha256(
                json.dumps([self._audience, self._task.scope, self._task.limit]).encode()
            ).hexdigest()
            connection = self._journal._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS task_budgets (task_id TEXT PRIMARY KEY, "
                    "configuration TEXT NOT NULL, remaining INTEGER NOT NULL CHECK(remaining>=0))"
                )
                connection.execute(
                    "INSERT INTO task_budgets VALUES(?,?,?) ON CONFLICT(task_id) DO NOTHING",
                    (task_key, configuration, self._task.limit),
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS revoked_tasks (task_id TEXT PRIMARY KEY)"
                )
                connection.execute(
                    "CREATE TRIGGER IF NOT EXISTS prevent_revoked_debit "
                    "BEFORE UPDATE OF remaining ON task_budgets WHEN EXISTS "
                    "(SELECT 1 FROM revoked_tasks WHERE task_id=OLD.task_id) "
                    "BEGIN SELECT RAISE(ABORT,'TASK_REVOKED'); END"
                )
                row = connection.execute(
                    "SELECT configuration FROM task_budgets WHERE task_id=?", (task_key,)
                ).fetchone()
                if row != (configuration,):
                    raise ValueError("TASK_CONFIGURATION_MISMATCH")
                self._journal._commit(connection)
            finally:
                connection.close()
            self._namespace += ":" + task_key
        self._key = secrets.token_bytes(32)
        self._redactor = AuditRedactor()
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.RLock()

    def _approver(self, authentication: object) -> ApproverIdentity:
        try:
            identity = self._verifier.verify(authentication)
            if type(identity) is not ApproverIdentity:
                raise ApprovalValidationError(ApprovalCode.UNVERIFIED_APPROVER)
            identity = ApproverIdentity.model_validate(identity, strict=True)
            if identity not in self._allowed:
                raise ApprovalValidationError(ApprovalCode.UNAUTHORIZED_APPROVER)
            return identity
        except ApprovalValidationError:
            raise
        except Exception:
            raise ApprovalValidationError(ApprovalCode.UNVERIFIED_APPROVER) from None

    def _require_active_task(self, connection: sqlite3.Connection) -> None:
        if (
            self._task is not None
            and connection.execute(
                "SELECT 1 FROM revoked_tasks WHERE task_id=?", (self._task.task_id.hex,)
            ).fetchone()
        ):
            raise ApprovalValidationError(ApprovalCode.TASK_REVOKED)

    def revoke_task(self, *, authentication: object = None) -> ApprovalCode:
        """Permanently stop this authority's configured task at the admission boundary."""
        try:
            operator = self._approver(authentication)
            if self._task is None:
                raise ApprovalValidationError(ApprovalCode.NOT_CONFIGURED)
            if operator.scope != self._task.scope:
                raise ApprovalValidationError(ApprovalCode.WRONG_SCOPE)
            connection = self._journal._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    "INSERT INTO revoked_tasks(task_id) VALUES(?) ON CONFLICT DO NOTHING",
                    (self._task.task_id.hex,),
                )
                if cursor.rowcount:
                    event = AuditEvent(
                        event_id=uuid.uuid4().hex,
                        attempt_id=uuid.uuid4().hex,
                        occurred_at=datetime.now(UTC).isoformat(timespec="microseconds"),
                        kind=EventKind.TASK_REVOKED,
                        decision=Decision.DENY,
                        reason=ApprovalCode.TASK_REVOKED,
                        task_ref=self._task_ref,
                        policy_ref=self._redactor.reference("authority", self._namespace),
                        approver_ref=self._redactor.reference("approver", operator.model_dump()),
                    )
                    self._journal._append_in_transaction(connection, event)
                self._journal._commit(connection)
                return ApprovalCode.TASK_REVOKED
            finally:
                connection.close()
        except ApprovalValidationError as error:
            return self._failure(error.code).reason
        except Exception:
            return ApprovalCode.STORAGE_UNAVAILABLE

    def _event(
        self,
        pending: _Pending,
        hashed: str,
        kind: EventKind,
        code: ApprovalCode,
        *,
        attempt_id: str | None = None,
        approver_ref: str | None = None,
    ) -> AuditEvent:
        references = self._redactor.request_references(pending.request)
        return AuditEvent(
            event_id=uuid.uuid4().hex,
            attempt_id=attempt_id or uuid.uuid4().hex,
            occurred_at=datetime.now(UTC).isoformat(timespec="microseconds"),
            kind=kind,
            reason=code,
            decision=Decision.REQUIRE_APPROVAL,
            policy_ref=pending.policy_ref,
            rule_refs=pending.rule_refs,
            task_ref=self._task_ref,
            approval_ref=self._redactor.reference("approval", hashed),
            approver_ref=approver_ref,
            request_ref=references.get("request_ref"),
            principal_ref=references.get("principal_ref"),
            scope_ref=references.get("scope_ref"),
            tool_ref=references.get("tool_ref"),
            resource_ref=references.get("resource_ref"),
        )

    def _failure(self, code: ApprovalCode) -> ApprovalResult:
        try:
            self._journal.append(
                AuditEvent(
                    event_id=uuid.uuid4().hex,
                    attempt_id=uuid.uuid4().hex,
                    occurred_at=datetime.now(UTC).isoformat(timespec="microseconds"),
                    kind=EventKind.AUTHORIZATION_BLOCKED,
                    decision=Decision.DENY,
                    reason=code,
                    task_ref=self._task_ref,
                    policy_ref=self._redactor.reference("authority", self._namespace),
                )
            )
        except Exception:
            code = ApprovalCode.STORAGE_UNAVAILABLE
        return ApprovalResult(ApprovalState.INVALID, code)

    def _create(
        self,
        request: AuthorizationContext,
        policy: PolicyDocument,
        decision: DecisionResult,
        attempt_id: str,
    ) -> PendingApproval:
        with self._lock:
            if (
                request.audience != self._audience
                or decision.decision is not Decision.REQUIRE_APPROVAL
            ):
                return PendingApproval(self._failure(ApprovalCode.INVALID_TRANSITION))
            if len(self._pending) >= self._capacity:
                self._free_expired_slot()
            if len(self._pending) >= self._capacity:
                return PendingApproval(self._failure(ApprovalCode.CAPACITY))
            reference = secrets.token_urlsafe(32)
            hashed = reference_hash(reference)
            digest = policy_digest(policy)
            now = time.time_ns()
            pending = _Pending(
                request,
                request_binding(self._key, self._namespace, request, digest),
                digest,
                self._redactor.reference("policy", policy.model_dump(mode="json")),
                tuple(self._redactor.reference("rule", name) for name in decision.matched_rule_ids),
                now + self._ttl_ns,
                time.monotonic_ns() + self._ttl_ns,
            )
            connection = self._journal._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._require_active_task(connection)
                connection.execute(
                    "INSERT INTO approvals(reference_hash,namespace,binding,scope_hash,"
                    "state,expires_at_ns) "
                    "VALUES(?,?,?,?,?,?)",
                    (
                        hashed,
                        self._namespace,
                        pending.binding,
                        self._redactor.reference("approval-scope", request.agent.scope),
                        ApprovalState.PENDING.value,
                        pending.expires_at_ns,
                    ),
                )
                self._journal._append_in_transaction(
                    connection,
                    self._event(
                        pending,
                        hashed,
                        EventKind.APPROVAL_PENDING,
                        ApprovalCode.PENDING,
                        attempt_id=attempt_id,
                    ),
                )
                self._journal._commit(connection)
                self._pending[hashed] = pending
                return PendingApproval(
                    ApprovalResult(ApprovalState.PENDING, ApprovalCode.PENDING), reference
                )
            except ApprovalValidationError as error:
                connection.rollback()
                return PendingApproval(self._failure(error.code))
            except Exception:
                raise AuditPersistenceError() from None
            finally:
                connection.close()

    def _free_expired_slot(self) -> None:
        """Bounded lazy expiry at capacity; no background worker or granting path."""
        for hashed, pending in tuple(self._pending.items()):
            if time.time_ns() < pending.expires_at_ns and time.monotonic_ns() < pending.deadline_ns:
                continue
            connection = self._journal._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                stored = self._load(connection, hashed, pending.request.agent.scope)
                if stored.state in _ACTIVE:
                    self._expire(connection, hashed, stored, pending)
                else:
                    self._pending.pop(hashed, None)
            finally:
                connection.close()
            if len(self._pending) < self._capacity:
                return

    def _load(self, connection: sqlite3.Connection, hashed: str, scope: str) -> _Stored:
        row = connection.execute(
            "SELECT binding,scope_hash,state,expires_at_ns,approver_ref FROM approvals "
            "WHERE reference_hash=? AND namespace=?",
            (hashed, self._namespace),
        ).fetchone()
        if row is None:
            raise ApprovalValidationError(ApprovalCode.UNKNOWN)
        if not hmac.compare_digest(row[1], self._redactor.reference("approval-scope", scope)):
            raise ApprovalValidationError(ApprovalCode.WRONG_SCOPE)
        if type(row[3]) is not int or row[3] <= 0:
            raise ValueError("INVALID_STORED_EXPIRY")
        return _Stored(row[0], row[1], ApprovalState(row[2]), row[3], row[4])

    def _expire(
        self,
        connection: sqlite3.Connection,
        hashed: str,
        stored: _Stored,
        pending: _Pending,
    ) -> bool:
        # Check after BEGIN IMMEDIATE, so lock waits cannot extend the approval.
        if time.time_ns() < stored.expires_at_ns and time.monotonic_ns() < pending.deadline_ns:
            return False
        cursor = connection.execute(
            "UPDATE approvals SET state='EXPIRED' WHERE reference_hash=? AND namespace=? "
            "AND state IN ('PENDING','APPROVED')",
            (hashed, self._namespace),
        )
        if cursor.rowcount != 1:
            raise ValueError("EXPIRY_TRANSITION_FAILED")
        self._journal._append_in_transaction(
            connection,
            self._event(
                pending,
                hashed,
                EventKind.APPROVAL_EXPIRED,
                ApprovalCode.EXPIRED,
            ),
        )
        self._journal._commit(connection)
        self._pending.pop(hashed, None)
        return True

    def review(
        self, reference: object, *, authentication: object = None
    ) -> ApprovalReview | ApprovalResult:
        return self._operate(reference, authentication=authentication)

    def approve(
        self,
        reference: object,
        *,
        expected_binding: object,
        authentication: object = None,
    ) -> ApprovalResult:
        result = self._operate(
            reference,
            authentication=authentication,
            target=ApprovalState.APPROVED,
            expected_binding=expected_binding,
        )
        assert isinstance(result, ApprovalResult)
        return result

    def reject(
        self,
        reference: object,
        *,
        expected_binding: object,
        authentication: object = None,
    ) -> ApprovalResult:
        result = self._operate(
            reference,
            authentication=authentication,
            target=ApprovalState.REJECTED,
            expected_binding=expected_binding,
        )
        assert isinstance(result, ApprovalResult)
        return result

    def cancel(
        self,
        reference: object,
        *,
        expected_binding: object,
        authentication: object = None,
    ) -> ApprovalResult:
        result = self._operate(
            reference,
            authentication=authentication,
            target=ApprovalState.CANCELLED,
            expected_binding=expected_binding,
        )
        assert isinstance(result, ApprovalResult)
        return result

    def _operate(
        self,
        reference: object,
        *,
        authentication: object,
        target: ApprovalState | None = None,
        expected_binding: object = None,
    ) -> ApprovalReview | ApprovalResult:
        try:
            identity = self._approver(authentication)
            hashed = reference_hash(reference)
            with self._lock:
                connection = self._journal._connect()
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    if target is ApprovalState.APPROVED:
                        self._require_active_task(connection)
                    stored = self._load(connection, hashed, identity.scope)
                    if stored.state not in _ACTIVE:
                        return ApprovalResult(stored.state, _STATE_CODES[stored.state])
                    pending = self._pending.get(hashed)
                    if pending is None or not hmac.compare_digest(stored.binding, pending.binding):
                        raise ApprovalValidationError(ApprovalCode.UNKNOWN)
                    if self._expire(connection, hashed, stored, pending):
                        return ApprovalResult(ApprovalState.EXPIRED, ApprovalCode.EXPIRED)
                    if target is None:
                        return ApprovalReview(
                            stored.state,
                            pending.binding,
                            pending.policy_digest,
                            pending.expires_at_ns,
                            pending.request,
                            self._task,
                        )
                    if (
                        type(expected_binding) is not str
                        or re.fullmatch(r"[0-9a-f]{64}", expected_binding) is None
                        or not hmac.compare_digest(expected_binding, pending.binding)
                    ):
                        raise ApprovalValidationError(ApprovalCode.BINDING_MISMATCH)
                    if (
                        stored.state is ApprovalState.APPROVED
                        and target is not ApprovalState.CANCELLED
                    ):
                        raise ApprovalValidationError(ApprovalCode.INVALID_TRANSITION)
                    approver_ref = self._redactor.reference(
                        "approver", identity.model_dump(mode="json")
                    )
                    cursor = connection.execute(
                        "UPDATE approvals SET state=?,approver_ref=? WHERE reference_hash=? "
                        "AND namespace=? AND state=?",
                        (target.value, approver_ref, hashed, self._namespace, stored.state.value),
                    )
                    if cursor.rowcount != 1:
                        raise ValueError("APPROVAL_TRANSITION_FAILED")
                    kind = {
                        ApprovalState.APPROVED: EventKind.APPROVAL_APPROVED,
                        ApprovalState.REJECTED: EventKind.APPROVAL_REJECTED,
                        ApprovalState.CANCELLED: EventKind.APPROVAL_CANCELLED,
                    }[target]
                    self._journal._append_in_transaction(
                        connection,
                        self._event(
                            pending,
                            hashed,
                            kind,
                            _STATE_CODES[target],
                            approver_ref=approver_ref,
                        ),
                    )
                    self._journal._commit(connection)
                    if target is ApprovalState.APPROVED:
                        self._pending[hashed] = replace(pending, approver_ref=approver_ref)
                    if target not in _ACTIVE:
                        self._pending.pop(hashed, None)
                    return ApprovalResult(target, _STATE_CODES[target])
                finally:
                    connection.close()
        except ApprovalValidationError as error:
            return self._failure(error.code)
        except Exception:
            return ApprovalResult(ApprovalState.INVALID, ApprovalCode.STORAGE_UNAVAILABLE)

    def _consume(
        self,
        reference: object,
        request: AuthorizationContext,
        policy: PolicyDocument,
        admission: AuditEvent,
    ) -> AuditReceipt:
        hashed = reference_hash(reference)
        with self._lock, self._journal._write_slot():
            connection = self._journal._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._require_active_task(connection)
                stored = self._load(connection, hashed, request.agent.scope)
                if stored.state not in _ACTIVE:
                    raise ApprovalValidationError(_STATE_CODES[stored.state])
                pending = self._pending.get(hashed)
                if pending is None:
                    raise ApprovalValidationError(ApprovalCode.UNKNOWN)
                if self._expire(connection, hashed, stored, pending):
                    raise ApprovalValidationError(ApprovalCode.EXPIRED)
                binding = request_binding(
                    self._key, self._namespace, request, policy_digest(policy)
                )
                if not hmac.compare_digest(binding, stored.binding) or not hmac.compare_digest(
                    binding, pending.binding
                ):
                    raise ApprovalValidationError(ApprovalCode.BINDING_MISMATCH)
                if stored.state is not ApprovalState.APPROVED:
                    raise ApprovalValidationError(ApprovalCode.PENDING)
                if (
                    stored.approver_ref is None
                    or pending.approver_ref is None
                    or not hmac.compare_digest(stored.approver_ref, pending.approver_ref)
                ):
                    raise ApprovalValidationError(ApprovalCode.UNVERIFIED_APPROVER)
                expected_ref = self._redactor.reference("approval", hashed)
                if (
                    admission.approval_ref != expected_ref
                    or admission.reason is not ApprovalCode.VALIDATED
                ):
                    raise ApprovalValidationError(ApprovalCode.BINDING_MISMATCH)
                if self._expire(connection, hashed, stored, pending):
                    raise ApprovalValidationError(ApprovalCode.EXPIRED)
                if self._task is not None:
                    if request.agent.scope != self._task.scope:
                        raise ApprovalValidationError(ApprovalCode.WRONG_SCOPE)
                    debit = connection.execute(
                        "UPDATE task_budgets SET remaining=remaining-1 "
                        "WHERE task_id=? AND remaining>0",
                        (self._task.task_id.hex,),
                    )
                    if debit.rowcount != 1:
                        raise ApprovalValidationError(ApprovalCode.BUDGET_EXHAUSTED)
                cursor = connection.execute(
                    "UPDATE approvals SET state='CONSUMED',consumed_attempt=? "
                    "WHERE reference_hash=? AND namespace=? AND state='APPROVED' AND binding=?",
                    (admission.attempt_id, hashed, self._namespace, binding),
                )
                if cursor.rowcount != 1:
                    raise ApprovalValidationError(ApprovalCode.CONSUMED)
                consumed = admission.model_copy(
                    update={
                        "event_id": uuid.uuid4().hex,
                        "kind": EventKind.APPROVAL_CONSUMED,
                        "reason": ApprovalCode.CONSUMED,
                        "approver_ref": stored.approver_ref,
                    }
                )
                self._journal._append_in_transaction(connection, consumed)
                receipt = self._journal._append_in_transaction(connection, admission)
                self._journal._commit(connection)
                self._pending.pop(hashed, None)
                return receipt
            except ApprovalValidationError:
                raise
            except Exception:
                raise AuditPersistenceError() from None
            finally:
                connection.close()
