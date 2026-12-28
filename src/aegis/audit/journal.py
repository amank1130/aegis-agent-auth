"""Durable, local SQLite security journal with one transaction per event."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from weakref import WeakValueDictionary

from aegis.approval.models import ApprovalCode
from aegis.audit.events import AuditEvent, EventKind
from aegis.errors import AuditPersistenceError

_TERMINAL = {EventKind.TOOL_SUCCEEDED, EventKind.TOOL_FAILED, EventKind.TOOL_INTERRUPTED}


class _Writer:
    """Process-local scheduling only. SQLite remains the transaction authority."""

    def __init__(self) -> None:
        self.lock = Lock()


_writers: WeakValueDictionary[Path, _Writer] = WeakValueDictionary()
_registry_lock = Lock()
_WAIT_SECONDS = 5.0


def _writer_for(path: Path) -> _Writer:
    if not _registry_lock.acquire(timeout=_WAIT_SECONDS):
        raise AuditPersistenceError()
    try:
        writer = _writers.get(path)
        if writer is None:
            writer = _Writer()
            _writers[path] = writer
        return writer
    finally:
        _registry_lock.release()


@dataclass(frozen=True, slots=True)
class AuditReceipt:
    event_id: str
    attempt_id: str
    sequence: int


class SQLiteAuditJournal:
    """Append-only through this API; database/file administrators remain trusted.

    A new connection per operation permits use by multiple threads. No in-memory
    database, URI connection, non-durable sink, or silent fallback is supported.

    serialize_appends lets cooperating journal instances in one process wait
    up to five seconds for a shared writer slot before opening SQLite. This
    covers append and atomic approval consumption with admission. Other
    approval lifecycle writes, initialization and other processes still rely
    on SQLite locking. No write is retried.
    """

    def __init__(self, path: str | Path, *, serialize_appends: bool = False) -> None:
        try:
            if type(serialize_appends) is not bool:
                raise ValueError
            raw = str(path)
            if (
                not raw
                or raw == ":memory:"
                or raw.lower().startswith("file:")
                or raw.startswith(("\\\\", "//"))
            ):
                raise ValueError
            self._path = Path(path).resolve()
            if self._path.drive.startswith("\\\\"):
                raise ValueError
            if not self._path.parent.is_dir():
                raise ValueError
            self._writer = _writer_for(self._path) if serialize_appends else None
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, 1, 2):
                    raise ValueError
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS audit_events ("
                    "sequence INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "event_id TEXT NOT NULL UNIQUE, attempt_id TEXT NOT NULL, "
                    "kind TEXT NOT NULL, event_json TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS one_admission ON audit_events(attempt_id) "
                    "WHERE kind = 'ADMISSION'"
                )
                connection.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS one_terminal ON audit_events(attempt_id) "
                    "WHERE kind IN ('TOOL_SUCCEEDED','TOOL_FAILED','TOOL_INTERRUPTED')"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS approvals ("
                    "reference_hash TEXT PRIMARY KEY, namespace TEXT NOT NULL, "
                    "binding TEXT NOT NULL, scope_hash TEXT NOT NULL, "
                    "state TEXT NOT NULL CHECK(state IN "
                    "('PENDING','APPROVED','REJECTED','CANCELLED','EXPIRED','CONSUMED')), "
                    "expires_at_ns INTEGER NOT NULL, approver_ref TEXT, "
                    "consumed_attempt TEXT UNIQUE)"
                )
                connection.execute("PRAGMA user_version = 2")
                self._commit(connection)
            finally:
                connection.close()
        except Exception:
            raise AuditPersistenceError() from None

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self._path), timeout=1.0, isolation_level=None)
        try:
            mode = connection.execute("PRAGMA journal_mode = DELETE").fetchone()[0]
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA trusted_schema = OFF")
            if mode != "delete" or connection.execute("PRAGMA synchronous").fetchone()[0] != 2:
                raise ValueError
            return connection
        except BaseException:
            connection.close()
            raise

    def _commit(self, connection: sqlite3.Connection) -> None:
        connection.commit()

    @contextmanager
    def _write_slot(self) -> Iterator[None]:
        writer = self._writer
        if writer is None:
            yield
            return
        if not writer.lock.acquire(timeout=_WAIT_SECONDS):
            raise AuditPersistenceError()
        try:
            yield
        finally:
            writer.lock.release()

    def append(self, event: AuditEvent) -> AuditReceipt:
        try:
            event = AuditEvent.model_validate(event, strict=True)
            if (
                event.kind in {EventKind.APPROVAL_CONSUMED, EventKind.TASK_REVOKED}
                or event.reason is ApprovalCode.VALIDATED
            ):
                raise ValueError("ATOMIC_APPROVAL_TRANSACTION_REQUIRED")
            with self._write_slot(), closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                receipt = self._append_in_transaction(connection, event)
                self._commit(connection)
                return receipt
        except Exception:
            raise AuditPersistenceError() from None

    def _append_in_transaction(
        self, connection: sqlite3.Connection, event: AuditEvent
    ) -> AuditReceipt:
        event = AuditEvent.model_validate(event, strict=True)
        if not connection.in_transaction:
            raise ValueError("TRANSACTION_REQUIRED")
        payload = event.model_dump_json()
        previous = connection.execute(
            "SELECT kind, event_json FROM audit_events WHERE attempt_id = ? ORDER BY sequence",
            (event.attempt_id,),
        ).fetchall()
        if event.kind in _TERMINAL:
            kinds = [row[0] for row in previous]
            if kinds not in (["ADMISSION"], ["APPROVAL_CONSUMED", "ADMISSION"]):
                raise ValueError
            admission = AuditEvent.model_validate_json(previous[-1][1])
            # An outcome must refer to the same authorized request and policy.
            for field in (
                "request_ref",
                "task_ref",
                "principal_ref",
                "scope_ref",
                "tool_ref",
                "resource_ref",
                "policy_ref",
                "rule_refs",
                "approval_ref",
            ):
                if getattr(event, field) != getattr(admission, field):
                    raise ValueError
        elif event.kind is EventKind.ADMISSION and event.reason is ApprovalCode.VALIDATED:
            if len(previous) != 1 or previous[0][0] != EventKind.APPROVAL_CONSUMED.value:
                raise ValueError
            consumed = AuditEvent.model_validate_json(previous[0][1])
            if any(
                getattr(event, field) != getattr(consumed, field)
                for field in (
                    "approval_ref",
                    "request_ref",
                    "policy_ref",
                    "task_ref",
                    "principal_ref",
                    "scope_ref",
                    "tool_ref",
                    "resource_ref",
                    "rule_refs",
                )
            ):
                raise ValueError
        elif previous:
            raise ValueError
        cursor = connection.execute(
            "INSERT INTO audit_events(event_id, attempt_id, kind, event_json) VALUES (?,?,?,?)",
            (event.event_id, event.attempt_id, event.kind.value, payload),
        )
        sequence = cursor.lastrowid
        if cursor.rowcount != 1 or sequence is None:
            raise ValueError
        stored = connection.execute(
            "SELECT event_json FROM audit_events WHERE sequence = ?", (sequence,)
        ).fetchone()
        if stored != (payload,):
            raise ValueError
        return AuditReceipt(event.event_id, event.attempt_id, sequence)

    def read_events(self) -> tuple[AuditEvent, ...]:
        try:
            connection = self._connect()
            try:
                rows = connection.execute(
                    "SELECT event_json FROM audit_events ORDER BY sequence"
                ).fetchall()
                return tuple(AuditEvent.model_validate_json(row[0]) for row in rows)
            finally:
                connection.close()
        except Exception:
            raise AuditPersistenceError() from None

    def export_jsonl(self) -> str:
        # Re-serialize validated records rather than returning arbitrary database text.
        return "".join(
            json.dumps(event.model_dump(mode="json"), separators=(",", ":")) + "\n"
            for event in self.read_events()
        )
