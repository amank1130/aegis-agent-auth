from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime
from unittest.mock import patch

from pydantic import ValidationError

from aegis import (
    AgentIdentity,
    AuditEvent,
    AuditPersistenceError,
    AuthorizationContext,
    Decision,
    EventKind,
    ExecutionStatus,
    ReasonCode,
    SQLiteAuditJournal,
)
from aegis.audit.events import OutcomeCode
from aegis.audit.redaction import AuditRedactor
from tests.audit_support import AuditTestCase
from tests.support import AUTHENTICATION, request, rule


class AuditJournalTests(AuditTestCase):
    def event(self, **updates: object) -> AuditEvent:
        values = dict(
            event_id=uuid.uuid4().hex,
            attempt_id=uuid.uuid4().hex,
            occurred_at=datetime.now(UTC).isoformat(timespec="microseconds"),
            kind=EventKind.AUTHORIZATION_BLOCKED,
            decision=Decision.DENY,
            reason=ReasonCode.NO_MATCH,
            policy_ref="a" * 64,
        )
        values.update(updates)
        return AuditEvent.model_validate(values)

    def test_events_survive_reopening(self) -> None:
        event = self.event()
        receipt = self.journal.append(event)
        self.assertEqual(receipt.event_id, event.event_id)
        self.assertEqual(receipt.sequence, 1)
        reopened = SQLiteAuditJournal(self.path)
        self.assertEqual(reopened.read_events(), (event,))
        self.assertEqual(json.loads(reopened.export_jsonl())["reason"], "NO_MATCH")

    def test_sqlite_durability_settings(self) -> None:
        connection = self.journal._connect()
        try:
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "delete")
            self.assertEqual(connection.execute("PRAGMA synchronous").fetchone()[0], 2)
        finally:
            connection.close()

    def test_in_memory_and_uri_sinks_rejected(self) -> None:
        for value in (":memory:", "file:test?mode=memory", "", "//server/share/audit.db"):
            with self.subTest(value=value), self.assertRaises(AuditPersistenceError):
                SQLiteAuditJournal(value)

    def test_invalid_parent_and_database_are_sanitized(self) -> None:
        with self.assertRaisesRegex(AuditPersistenceError, "^AUDIT_UNAVAILABLE$"):
            SQLiteAuditJournal(self.directory / "missing-secret" / "audit.db")
        invalid = self.directory / "invalid.sqlite3"
        invalid.write_bytes(b"not-a-database-secret")
        with self.assertRaisesRegex(AuditPersistenceError, "^AUDIT_UNAVAILABLE$"):
            SQLiteAuditJournal(invalid)

    def test_unknown_schema_version_fails_closed(self) -> None:
        other = self.directory / "future.sqlite3"
        with closing(sqlite3.connect(other)) as connection, connection:
            connection.execute("PRAGMA user_version = 99")
        with self.assertRaises(AuditPersistenceError):
            SQLiteAuditJournal(other)

    def test_uncommitted_insert_rolls_back(self) -> None:
        with patch.object(self.journal, "_commit", side_effect=sqlite3.OperationalError("secret")):
            with self.assertRaisesRegex(AuditPersistenceError, "^AUDIT_UNAVAILABLE$"):
                self.journal.append(self.event())
        self.assertEqual(self.journal.read_events(), ())

    def test_duplicate_event_or_attempt_is_rejected(self) -> None:
        event = self.event()
        self.journal.append(event)
        for duplicate in (event, event.model_copy(update={"event_id": uuid.uuid4().hex})):
            with self.assertRaises(AuditPersistenceError):
                self.journal.append(duplicate)
        self.assertEqual(len(self.journal.read_events()), 1)

    def test_terminal_event_requires_matching_admission(self) -> None:
        terminal = self.event(
            kind=EventKind.TOOL_SUCCEEDED,
            decision=Decision.ALLOW,
            reason=OutcomeCode.COMPLETED,
        )
        with self.assertRaises(AuditPersistenceError):
            self.journal.append(terminal)

    def test_mismatched_outcome_reference_and_duplicate_terminal_rejected(self) -> None:
        self.executor().execute(request(), authentication=AUTHENTICATION)
        admission, terminal = self.journal.read_events()
        with self.assertRaises(AuditPersistenceError):
            self.journal.append(terminal.model_copy(update={"event_id": uuid.uuid4().hex}))
        # A separate new attempt with valid admission, but mismatched outcome metadata.
        attempt_id = uuid.uuid4().hex
        self.journal.append(
            admission.model_copy(update={"event_id": uuid.uuid4().hex, "attempt_id": attempt_id})
        )
        changed = terminal.model_copy(
            update={"event_id": uuid.uuid4().hex, "attempt_id": attempt_id, "request_ref": "b" * 64}
        )
        with self.assertRaises(AuditPersistenceError):
            self.journal.append(changed)

    def test_event_schema_rejects_arbitrary_text_and_sensitive_fields(self) -> None:
        for changes in (
            {"arguments": {"password": "secret"}},
            {"credentials": "secret"},
            {"output": "secret"},
            {"reason": "secret"},
            {"resource_ref": "secret\nINJECTED"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                self.event(**changes)

    def test_invalid_event_semantics_rejected(self) -> None:
        for changes in (
            {"decision": Decision.ALLOW},
            {"decision": Decision.REQUIRE_APPROVAL, "reason": ReasonCode.EXPLICIT_DENY},
            {"reason": ReasonCode.EXPLICIT_ALLOW},
            {"reason": ReasonCode.APPROVAL_REQUIRED},
            {"kind": EventKind.ADMISSION},
            {
                "kind": EventKind.TOOL_SUCCEEDED,
                "decision": Decision.ALLOW,
                "reason": OutcomeCode.TOOL_EXCEPTION,
            },
        ):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                self.event(**changes)

    def test_corrupt_event_is_not_exported(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "INSERT INTO audit_events(event_id,attempt_id,kind,event_json) VALUES(?,?,?,?)",
                (uuid.uuid4().hex, uuid.uuid4().hex, "FAKE", '{"password":"secret"}'),
            )
        with self.assertRaisesRegex(AuditPersistenceError, "^AUDIT_UNAVAILABLE$"):
            self.journal.export_jsonl()

    def test_raw_arguments_credentials_and_outputs_never_persist(self) -> None:
        secrets = [
            "password-SENTINEL",
            "Bearer token-SENTINEL",
            "output-SENTINEL",
            "nested-SENTINEL",
        ]
        self.handler.return_value = {"sensitive": secrets[2]}
        value = request(
            arguments={
                "document_id": "public",
                "metadata": {
                    "password": secrets[0],
                    "Authorization": secrets[1],
                    "nested": [{"secret": secrets[3]}],
                    "line": "\nFORGED_EVENT",
                },
            }
        )
        result = self.executor().execute(value, authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        exported = self.journal.export_jsonl()
        database = self.path.read_bytes()
        for secret in secrets + ["FORGED_EVENT", "document_id", "Authorization", "password"]:
            self.assertNotIn(secret, exported)
            self.assertNotIn(secret.encode(), database)
        self.assertEqual(len(exported.splitlines()), 2)

    def test_all_caller_controlled_identifiers_are_redacted(self) -> None:
        secret_id = "SECRET_IDENTIFIER_SENTINEL"
        verifier = type(
            "Verifier",
            (),
            {"verify": lambda self, evidence: AgentIdentity(agent_id=secret_id, scope="demo")},
        )()
        entry = rule(agents=[secret_id])
        entry["id"] = secret_id
        value = request(request_id=secret_id, agent={"agent_id": secret_id, "scope": "demo"})
        result = self.executor(entry, identity_verifier=verifier).execute(value)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertNotIn(secret_id, self.journal.export_jsonl())
        self.assertNotIn(secret_id.encode(), self.path.read_bytes())

    def test_redaction_references_are_typed_stable_and_keyed(self) -> None:
        redactor = AuditRedactor()
        self.assertEqual(
            redactor.reference("value", {"a": 1, "b": 2}),
            redactor.reference("value", {"b": 2, "a": 1}),
        )
        self.assertNotEqual(redactor.reference("value", True), redactor.reference("value", 1))
        self.assertNotEqual(redactor.reference("a", "secret"), redactor.reference("b", "secret"))
        self.assertNotEqual(
            redactor.reference("a", "secret"), AuditRedactor().reference("a", "secret")
        )

    def test_changed_effective_arguments_change_request_reference(self) -> None:
        redactor = AuditRedactor()
        first = AuthorizationContext.model_validate(request())
        changed = AuthorizationContext.model_validate(
            request(arguments={"document_id": "public", "limit": 1})
        )
        self.assertNotEqual(
            redactor.request_references(first)["request_ref"],
            redactor.request_references(changed)["request_ref"],
        )
