"""Snapshot a task's redacted audit history without initializing or migrating the journal."""

import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import UUID

from aegis.audit.events import AuditEvent, EventKind, OutcomeCode


def task_reference(task_id: UUID) -> str:
    return hashlib.sha256(b"aegis-task:" + task_id.bytes).hexdigest()


def inspect_task(path: Path, task_id: UUID) -> dict[str, object]:
    if str(path).startswith(("//", "\\\\")):
        raise ValueError("LOCAL_JOURNAL_REQUIRED")
    uri = path.resolve(strict=True).as_uri() + "?mode=ro"
    timeline: list[dict[str, object]] = []
    outcomes: dict[str, str] = {}
    cutoff = None
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        row = db.execute(
            "SELECT remaining FROM task_budgets WHERE task_id=?", (task_id.hex,)
        ).fetchone()
        if row is None or type(row[0]) is not int or row[0] < 0:
            raise ValueError("UNKNOWN_OR_INVALID_TASK")
        revoked_table = db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='revoked_tasks'"
        ).fetchone()
        revoked = bool(
            revoked_table
            and db.execute("SELECT 1 FROM revoked_tasks WHERE task_id=?", (task_id.hex,)).fetchone()
        )
        for seq, raw in db.execute(
            "SELECT sequence,event_json FROM audit_events "
            "WHERE json_extract(event_json,'$.task_ref')=? ORDER BY sequence",
            (task_reference(task_id),),
        ):
            event = AuditEvent.model_validate_json(raw)
            kind = event.kind
            attempt = event.attempt_id
            if kind is EventKind.TASK_REVOKED:
                if cutoff is not None:
                    raise ValueError("DUPLICATE_CUTOFF")
                cutoff = seq
            elif kind is EventKind.ADMISSION:
                if cutoff is not None or attempt in outcomes:
                    raise ValueError("INVALID_ADMISSION")
                outcomes[attempt] = "UNCERTAIN"
            elif kind in {
                EventKind.TOOL_SUCCEEDED,
                EventKind.TOOL_FAILED,
                EventKind.TOOL_INTERRUPTED,
            }:
                if attempt not in outcomes:
                    raise ValueError("MISSING_ADMISSION")
                if event.reason in {
                    OutcomeCode.RECEIVER_CONFIRMED,
                    OutcomeCode.RECEIVER_QUEUED,
                    OutcomeCode.RECEIVER_REJECTED,
                }:
                    outcomes[attempt] = event.reason.value
                elif kind is EventKind.TOOL_SUCCEEDED:
                    outcomes[attempt] = "HANDLER_COMPLETED"
                elif (
                    kind is EventKind.TOOL_FAILED
                    and event.reason is not OutcomeCode.ACKNOWLEDGMENT_MISSING
                ):
                    outcomes[attempt] = "HANDLER_FAILED"
            timeline.append(
                {
                    "sequence": seq,
                    "attempt_id": attempt,
                    "event": kind.value,
                    "reason": event.reason.value,
                }
            )
        if revoked != (cutoff is not None):
            raise ValueError("INCONSISTENT_CUTOFF")
    return {
        "view": "journal",
        "state": "REVOKED" if revoked else "ACTIVE",
        "remaining_slots": row[0],
        "revocation_sequence": cutoff,
        "recorded_admissions": len(outcomes),
        "admitted_attempts": outcomes,
        "events": timeline,
    }
