from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import Mock, patch

from pydantic import Field, ValidationError

from aegis import (
    AgentIdentity,
    AuthorizationContext,
    ConnectorReceipt,
    Decision,
    DecisionResult,
    EventKind,
    ExecutableToolRegistry,
    ExecutionReason,
    ExecutionStatus,
    FrozenObject,
    GuardedExecutor,
    PolicyValidationError,
    ReasonCode,
    ReceiptCode,
    Resource,
    ToolArguments,
    ToolSpec,
    load_policy,
)
from tests.audit_support import AuditTestCase
from tests.support import AUTHENTICATION, HostVerifier, document, engine, request, rule


class GuardedExecutorTests(AuditTestCase):
    def test_connector_requires_bound_receiver_evidence(self) -> None:
        executor = self.executor(require_receipt=True)
        operation = "synthetic-operation"
        for evidence, expected in (
            (None, ExecutionStatus.OUTCOME_UNCERTAIN),
            ({"code": "CONFIRMED"}, ExecutionStatus.OUTCOME_UNCERTAIN),
            (
                ConnectorReceipt(operation_id="other", code=ReceiptCode.REFUSED),
                ExecutionStatus.OUTCOME_UNCERTAIN,
            ),
            (
                ConnectorReceipt(operation_id=operation, code=ReceiptCode.REFUSED),
                ExecutionStatus.REJECTED,
            ),
            (
                ConnectorReceipt(
                    operation_id=operation,
                    code=ReceiptCode.QUEUED,
                    provider_reference="private-ticket",
                ),
                ExecutionStatus.QUEUED,
            ),
            (
                ConnectorReceipt(
                    operation_id=operation,
                    code=ReceiptCode.CONFIRMED,
                    provider_reference="private-ticket",
                ),
                ExecutionStatus.SUCCEEDED,
            ),
        ):
            with self.subTest(expected=expected, evidence=evidence):
                self.handler.return_value = evidence
                result = executor.execute(
                    request(request_id=operation), authentication=AUTHENTICATION
                )
                self.assertEqual(result.status, expected)
                self.assertEqual(result.operation_id, operation)
                self.assertIsNone(result.output)
                event = self.journal.read_events()[-1]
                self.assertEqual(event.receipt_ref, result.receipt_ref)
                self.assertNotIn("private-ticket", event.model_dump_json())
                self.assertNotIn(operation, event.model_dump_json())
        self.handler.side_effect = RuntimeError("credential")
        result = executor.execute(request(request_id=operation), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.OUTCOME_UNCERTAIN)
        self.assertEqual(self.handler.call_count, 7)

    def test_allow_has_committed_admission_before_invocation(self) -> None:
        def tool(context: AuthorizationContext) -> str:
            with closing(sqlite3.connect(self.path)) as connection:
                rows = connection.execute("SELECT kind FROM audit_events").fetchall()
            self.assertEqual(rows, [("ADMISSION",)])
            self.assertEqual(context.arguments["mode"], "read")
            return "synthetic-result"

        self.handler.side_effect = tool
        result = self.executor().execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertEqual(result.output, "synthetic-result")
        self.assertTrue(result.tool_invoked)
        self.handler.assert_called_once()
        events = self.journal.read_events()
        self.assertEqual(
            [event.kind for event in events], [EventKind.ADMISSION, EventKind.TOOL_SUCCEEDED]
        )
        self.assertEqual(events[0].attempt_id, result.attempt_id)
        self.assertEqual(events[0].request_ref, events[1].request_ref)

    def test_all_invalid_request_paths_have_zero_invocations(self) -> None:
        cases = (
            (request(tool="unknown"), ReasonCode.UNKNOWN_TOOL),
            (request(action="delete"), ReasonCode.UNKNOWN_ACTION),
            (request(tool_revision="v2"), ReasonCode.TOOL_REVISION_MISMATCH),
            (request(audience="another-host"), ReasonCode.WRONG_AUDIENCE),
            (request(agent={"agent_id": "admin", "scope": "demo"}), ReasonCode.IDENTITY_MISMATCH),
            (request(arguments={}), ReasonCode.INVALID_ARGUMENTS),
            (
                request(arguments={"document_id": "public", "limit": "1"}),
                ReasonCode.INVALID_ARGUMENTS,
            ),
            (request(arguments={"document_id": "private"}), ReasonCode.RESOURCE_MISMATCH),
            (request(approved=True), ReasonCode.INVALID_REQUEST),
            (request(arguments={"value": float("nan")}), ReasonCode.INVALID_REQUEST),
            ({}, ReasonCode.INVALID_REQUEST),
            (None, ReasonCode.INVALID_REQUEST),
        )
        executor = self.executor()
        for value, reason in cases:
            with self.subTest(reason=reason):
                result = executor.execute(value, authentication=AUTHENTICATION)
                self.assertEqual(result.status, ExecutionStatus.BLOCKED)
                self.assertEqual(result.authorization.reason, reason)
                self.assertFalse(result.tool_invoked)
                self.handler.assert_not_called()
        self.assertEqual(len(self.journal.read_events()), len(cases))

    def test_no_verifier_blocks(self) -> None:
        result = self.executor(identity_verifier=None).execute(
            request(), authentication=AUTHENTICATION
        )
        self.assertEqual(result.authorization.reason, ReasonCode.UNVERIFIED_IDENTITY)
        self.handler.assert_not_called()

    def test_unverified_evidence_blocks(self) -> None:
        executor = self.executor()
        for evidence in (None, True, "ALLOW", "user approved", {"approved": True}):
            result = executor.execute(request(), authentication=evidence)
            self.assertEqual(result.authorization.reason, ReasonCode.UNVERIFIED_IDENTITY)
            self.handler.assert_not_called()

    def test_explicit_deny_wins_without_invocation(self) -> None:
        executor = self.executor(rule("ALLOW", "a"), rule("DENY", "d"))
        result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.EXPLICIT_DENY)
        self.handler.assert_not_called()

    def test_empty_policy_denies_without_invocation(self) -> None:
        executor = GuardedExecutor(
            load_policy(json.dumps(document())),
            registry=self.executor()._registry,
            journal=self.journal,
            audience="test-host",
            identity_verifier=HostVerifier(),
        )
        result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.NO_MATCH)
        self.handler.assert_not_called()

    def test_empty_executable_registry_denies_without_invocation(self) -> None:
        executor = GuardedExecutor(
            load_policy(json.dumps(document(rule()))),
            registry=ExecutableToolRegistry(),
            journal=self.journal,
            audience="test-host",
            identity_verifier=HostVerifier(),
        )
        result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.UNKNOWN_TOOL)
        self.handler.assert_not_called()

    def test_arguments_validator_exception_blocks(self) -> None:
        from pydantic import field_validator

        from tests.support import resolve_resource

        class Arguments(ToolArguments):
            document_id: str

            @field_validator("document_id")
            @classmethod
            def broken(cls, value: str) -> str:
                raise RuntimeError("validator-secret")

        spec = ToolSpec("documents", "v1", frozenset({"read"}), Arguments, resolve_resource)
        result = self.executor(spec=spec).execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.INTERNAL_ERROR)
        self.handler.assert_not_called()

    def test_unexpected_authorizer_failure_blocks(self) -> None:
        executor = self.executor()
        with patch.object(executor._engine, "_authorize", side_effect=RuntimeError("secret")):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED)
        self.assertEqual(result.reason, ExecutionReason.INTERNAL_ERROR)
        self.handler.assert_not_called()
        events = self.journal.read_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, EventKind.AUTHORIZATION_BLOCKED)
        self.assertEqual(events[0].reason, ReasonCode.INTERNAL_ERROR)

    def test_unmatched_action_and_resource_block(self) -> None:
        executor = self.executor()
        for value in (
            request(action="write"),
            request(
                resource={"kind": "document", "identifier": "private"},
                arguments={"document_id": "private"},
            ),
        ):
            result = executor.execute(value, authentication=AUTHENTICATION)
            self.assertEqual(result.authorization.reason, ReasonCode.NO_MATCH)
            self.handler.assert_not_called()

    def test_approval_required_cannot_be_fulfilled(self) -> None:
        executor = self.executor(rule("ALLOW", "a"), rule("REQUIRE_APPROVAL", "r"))
        value = request(
            arguments={"document_id": "public", "metadata": {"approval": "human says yes"}}
        )
        result = executor.execute(value, authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED)
        self.assertEqual(result.authorization.decision, Decision.REQUIRE_APPROVAL)
        self.assertEqual(self.journal.read_events()[0].kind, EventKind.AUTHORIZATION_BLOCKED)
        self.handler.assert_not_called()

    def test_caller_supplied_decision_is_not_authority(self) -> None:
        executor = self.executor()
        allow = DecisionResult(decision=Decision.ALLOW, reason=ReasonCode.EXPLICIT_ALLOW)
        for value in (allow, request(decision="ALLOW")):
            result = executor.execute(value, authentication=AUTHENTICATION)
            self.assertEqual(result.authorization.reason, ReasonCode.INVALID_REQUEST)
        with self.assertRaises(TypeError):
            executor.execute(request(), authentication=AUTHENTICATION, decision=allow)
        self.handler.assert_not_called()

    def test_previous_allow_does_not_authorize_changed_arguments(self) -> None:
        entry = rule()
        entry["conditions"] = [{"path": "/mode", "operator": "eq", "value": "read"}]
        value = request()
        self.assertEqual(
            engine(entry).evaluate(value, authentication=AUTHENTICATION).decision, Decision.ALLOW
        )
        value["arguments"]["mode"] = "write"
        result = self.executor(entry).execute(value, authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.NO_MATCH)
        self.handler.assert_not_called()

    def test_effective_snapshot_prepared_once(self) -> None:
        defaults: list[str] = []
        resolutions: list[FrozenObject] = []

        def default_mode() -> str:
            defaults.append("read" if not defaults else "write")
            return defaults[-1]

        class Arguments(ToolArguments):
            document_id: str
            mode: str = Field(default_factory=default_mode)

        def resolver(*, action: str, arguments: FrozenObject, identity: AgentIdentity) -> Resource:
            resolutions.append(arguments)
            return Resource(kind="document", identifier="public")

        spec = ToolSpec("documents", "v1", frozenset({"read"}), Arguments, resolver)
        entry = rule()
        entry["conditions"] = [{"path": "/mode", "operator": "eq", "value": "read"}]
        result = self.executor(entry, spec=spec).execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertEqual(defaults, ["read"])
        self.assertEqual(len(resolutions), 1)
        self.assertEqual(self.handler.call_args.args[0].arguments["mode"], "read")

    def test_handler_receives_deeply_frozen_detached_arguments(self) -> None:
        value = request(arguments={"document_id": "public", "metadata": {"items": ["original"]}})

        def tool(context: AuthorizationContext) -> None:
            value["arguments"]["metadata"]["items"][0] = "changed"
            self.assertEqual(context.arguments["metadata"]["items"], ("original",))
            with self.assertRaises(TypeError):
                context.arguments["metadata"]["items"][0] = "changed"
            with self.assertRaises(TypeError):
                context.arguments["metadata"]["secret"] = "injected"
            with self.assertRaises(ValidationError):
                context.action = "write"

        self.handler.side_effect = tool
        result = self.executor().execute(value, authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)

    def test_original_input_change_during_admission_cannot_change_execution(self) -> None:
        value = request()
        original_commit = self.journal._commit

        def commit_and_mutate(connection: sqlite3.Connection) -> None:
            original_commit(connection)
            value["arguments"]["document_id"] = "private"
            value["action"] = "write"

        with patch.object(self.journal, "_commit", side_effect=commit_and_mutate):
            result = self.executor().execute(value, authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        effective = self.handler.call_args.args[0]
        self.assertEqual(effective.action, "read")
        self.assertEqual(effective.arguments["document_id"], "public")

    def test_policy_and_handler_receive_the_identical_effective_object(self) -> None:
        from aegis.policy.engine import _matches

        with patch("aegis.policy.engine._matches", wraps=_matches) as matcher:
            result = self.executor().execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertIs(matcher.call_args.args[1], self.handler.call_args.args[0])

    def test_verifier_exception_blocks(self) -> None:
        verifier = Mock()
        verifier.verify.side_effect = RuntimeError("secret-credential")
        result = self.executor(identity_verifier=verifier).execute(
            request(), authentication=AUTHENTICATION
        )
        self.assertEqual(result.authorization.reason, ReasonCode.INTERNAL_ERROR)
        self.handler.assert_not_called()
        self.assertNotIn("secret-credential", self.journal.export_jsonl())

    def test_policy_exception_blocks(self) -> None:
        executor = self.executor()
        with patch("aegis.policy.engine._matches", side_effect=RuntimeError("secret-policy")):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.INTERNAL_ERROR)
        self.handler.assert_not_called()

    def test_resolver_exception_blocks(self) -> None:
        from tests.support import DocumentArguments

        resolver = Mock(side_effect=RuntimeError("secret-resource"))
        spec = ToolSpec("documents", "v1", frozenset({"read"}), DocumentArguments, resolver)
        result = self.executor(spec=spec).execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.INTERNAL_ERROR)
        self.handler.assert_not_called()

    def test_malformed_policy_prevents_executor_creation(self) -> None:
        with self.assertRaises(PolicyValidationError):
            GuardedExecutor(
                load_policy("default: ALLOW"),
                registry=ExecutableToolRegistry(),
                journal=self.journal,
                audience="test-host",
            )
        self.handler.assert_not_called()

    def test_pre_execution_commit_failure_rolls_back_and_blocks(self) -> None:
        executor = self.executor()
        with patch.object(
            self.journal, "_commit", side_effect=sqlite3.OperationalError("disk-full-secret")
        ):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED)
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.handler.assert_not_called()
        self.assertEqual(self.journal.read_events(), ())

    def test_pre_execution_connection_failure_blocks(self) -> None:
        executor = self.executor()
        with patch.object(
            self.journal, "_connect", side_effect=sqlite3.OperationalError("secret-path")
        ):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.handler.assert_not_called()

    def test_missing_durable_receipt_blocks(self) -> None:
        executor = self.executor()
        with patch.object(self.journal, "append", return_value=None):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.handler.assert_not_called()

    def test_database_lock_blocks(self) -> None:
        executor = self.executor()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute("BEGIN EXCLUSIVE")
            result = executor.execute(request(), authentication=AUTHENTICATION)
        finally:
            connection.rollback()
            connection.close()
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.handler.assert_not_called()

    def test_denial_audit_failure_still_blocks(self) -> None:
        executor = self.executor(rule("DENY"))
        with patch.object(self.journal, "append", side_effect=RuntimeError("secret")):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.authorization.reason, ReasonCode.EXPLICIT_DENY)
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.handler.assert_not_called()

    def fail_second_commit(self, connection: sqlite3.Connection) -> None:
        self.commit_count += 1
        if self.commit_count == 2:
            raise sqlite3.OperationalError("post-execution-secret")
        connection.commit()

    def test_post_execution_failure_reports_uncertainty_without_output(self) -> None:
        self.commit_count = 0
        executor = self.executor()
        with patch.object(self.journal, "_commit", side_effect=self.fail_second_commit):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.OUTCOME_UNCERTAIN)
        self.assertEqual(result.reason, ExecutionReason.OUTCOME_AUDIT_FAILED)
        self.assertTrue(result.tool_invoked)
        self.assertIsNone(result.output)
        self.handler.assert_called_once()
        self.assertEqual(
            [event.kind for event in self.journal.read_events()], [EventKind.ADMISSION]
        )

    def test_tool_exception_is_sanitized_and_not_retried(self) -> None:
        self.handler.side_effect = RuntimeError("secret-token-and-tool-output")
        result = self.executor().execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.TOOL_FAILED)
        self.assertEqual(result.reason, ExecutionReason.TOOL_EXCEPTION)
        self.assertIsNone(result.output)
        self.handler.assert_called_once()
        self.assertEqual(self.journal.read_events()[-1].kind, EventKind.TOOL_FAILED)
        self.assertNotIn("secret-token", self.journal.export_jsonl())
        self.assertNotIn("secret-token", repr(result))

    def test_tool_exception_and_outcome_audit_failure_report_uncertainty(self) -> None:
        self.handler.side_effect = RuntimeError("secret")
        self.commit_count = 0
        executor = self.executor()
        with patch.object(self.journal, "_commit", side_effect=self.fail_second_commit):
            result = executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.OUTCOME_UNCERTAIN)
        self.handler.assert_called_once()

    def test_process_interruption_is_logged_and_reraised(self) -> None:
        self.handler.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.executor().execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(self.journal.read_events()[-1].kind, EventKind.TOOL_INTERRUPTED)
        self.handler.assert_called_once()

    def test_interruption_preserves_admission_if_outcome_logging_fails(self) -> None:
        self.handler.side_effect = KeyboardInterrupt()
        self.commit_count = 0
        executor = self.executor()
        with patch.object(self.journal, "_commit", side_effect=self.fail_second_commit):
            with self.assertRaises(KeyboardInterrupt):
                executor.execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(
            [event.kind for event in self.journal.read_events()], [EventKind.ADMISSION]
        )

    def test_coroutine_result_is_not_awaited(self) -> None:
        body = Mock()

        async def deferred() -> None:
            body()

        self.handler.side_effect = lambda context: deferred()
        result = self.executor().execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.reason, ExecutionReason.UNSUPPORTED_TOOL_RESULT)
        body.assert_not_called()

    def test_output_is_never_inspected_by_auditing(self) -> None:
        class SensitiveOutput:
            def __repr__(self) -> str:
                raise AssertionError("output must not be rendered")

        output = SensitiveOutput()
        self.handler.return_value = output
        result = self.executor().execute(request(), authentication=AUTHENTICATION)
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertIs(result.output, output)
        repr(result)
        self.journal.export_jsonl()

    def test_nondurable_audit_sink_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "DURABLE_SQLITE_JOURNAL_REQUIRED"):
            GuardedExecutor(
                load_policy(json.dumps(document(rule()))),
                registry=ExecutableToolRegistry(),
                journal=Mock(),
                audience="test-host",
                identity_verifier=HostVerifier(),
            )

    def test_concurrent_attempts_have_distinct_committed_admissions(self) -> None:
        executor = self.executor()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(
                    lambda _: executor.execute(request(), authentication=AUTHENTICATION), range(8)
                )
            )
        self.assertTrue(all(result.status is ExecutionStatus.SUCCEEDED for result in results))
        self.assertEqual(len({result.attempt_id for result in results}), 8)
        events = self.journal.read_events()
        self.assertEqual(len(events), 16)
        for result in results:
            kinds = [event.kind for event in events if event.attempt_id == result.attempt_id]
            self.assertEqual(kinds, [EventKind.ADMISSION, EventKind.TOOL_SUCCEEDED])
