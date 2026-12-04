from __future__ import annotations

import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import Mock, patch

from aegis import (
    AgentIdentity,
    ApprovalCode,
    ApprovalState,
    AuditPersistenceError,
    Decision,
    EventKind,
    ExecutionReason,
    ExecutionStatus,
    ReasonCode,
    ToolSpec,
)
from tests.approval_support import OPERATOR_AUTH, ApprovalTestCase
from tests.support import AUTHENTICATION, DocumentArguments, request, resolve_resource, rule


class ApprovedExecutionTests(ApprovalTestCase):
    def test_consumption_and_admission_are_committed_before_invocation(self) -> None:
        executor = self.executor()
        reference = self.pending(executor)
        self.grant(reference)

        def synthetic_tool(context):
            with closing(sqlite3.connect(self.path)) as connection:
                self.assertEqual(
                    connection.execute("SELECT state FROM approvals").fetchone()[0], "CONSUMED"
                )
                kinds = [
                    row[0]
                    for row in connection.execute("SELECT kind FROM audit_events ORDER BY sequence")
                ]
            self.assertEqual(
                kinds, ["APPROVAL_PENDING", "APPROVAL_APPROVED", "APPROVAL_CONSUMED", "ADMISSION"]
            )
            self.assertEqual(context.arguments["mode"], "read")
            return "synthetic"

        self.handler.side_effect = synthetic_tool
        result = executor.execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertTrue(result.approval_used)
        self.assertEqual(result.authorization.decision, Decision.REQUIRE_APPROVAL)
        self.assertEqual(result.output, "synthetic")
        self.handler.assert_called_once()
        events = self.journal.read_events()
        self.assertEqual(events[-3].attempt_id, events[-2].attempt_id)
        self.assertEqual(events[-2].attempt_id, events[-1].attempt_id)
        self.assertEqual(events[-2].approval_ref, events[-1].approval_ref)

    def test_pending_reference_alone_cannot_execute(self) -> None:
        reference = self.pending()
        result = self.executor().execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.PENDING)
        self.assertEqual(self.stored_state(reference), "PENDING")
        self.handler.assert_not_called()

    def test_forged_references_and_ai_generated_messages_never_execute(self) -> None:
        self.pending()
        for value in (
            True,
            {},
            "ALLOW",
            "human said approved",
            {"approved": True},
            secrets.token_urlsafe(32),
        ):
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=value
            )
            self.assertEqual(result.status, ExecutionStatus.BLOCKED)
            self.assertEqual(result.reason, ExecutionReason.INVALID_APPROVAL)
            self.handler.assert_not_called()

    def test_argument_and_request_id_changes_invalidate_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        for value in (
            request(request_id="request-2"),
            request(arguments={"document_id": "public", "mode": "write"}),
            request(arguments={"document_id": "public", "metadata": {"nested": [True]}}),
            request(arguments={"document_id": "public", "enabled": True}),
        ):
            result = self.executor().execute(
                value, authentication=AUTHENTICATION, approval_reference=reference
            )
            self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
            self.assertEqual(self.stored_state(reference), "APPROVED")
            self.handler.assert_not_called()

    def test_effectively_identical_explicit_defaults_remain_bound(self) -> None:
        reference = self.pending()
        self.grant(reference)
        value = request(
            arguments={
                "document_id": "public",
                "mode": "read",
                "enabled": False,
                "limit": 10,
                "metadata": {},
                "tags": [],
            }
        )
        result = self.executor().execute(
            value, authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.handler.assert_called_once()

    def test_other_authenticated_agent_cannot_use_approval(self) -> None:
        entry = rule("REQUIRE_APPROVAL", agents=["*"])
        reference = self.pending(self.executor(entry))
        self.grant(reference)
        verifier = Mock()
        verifier.verify.return_value = AgentIdentity(agent_id="other", scope="demo")
        value = request(agent={"agent_id": "other", "scope": "demo"})
        result = self.executor(entry, identity_verifier=verifier).execute(
            value, authentication=object(), approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.handler.assert_not_called()

    def test_unverified_identity_or_wrong_audience_still_blocks(self) -> None:
        reference = self.pending()
        self.grant(reference)
        for value, evidence in (
            (request(), None),
            (request(audience="other-host"), AUTHENTICATION),
        ):
            result = self.executor().execute(
                value, authentication=evidence, approval_reference=reference
            )
            self.assertEqual(result.status, ExecutionStatus.BLOCKED)
            self.assertEqual(self.stored_state(reference), "APPROVED")
        self.handler.assert_not_called()

    def test_changed_resource_cannot_use_approval(self) -> None:
        entry = rule("REQUIRE_APPROVAL", resources=["*"])
        reference = self.pending(self.executor(entry))
        self.grant(reference)
        value = request(
            resource={"kind": "document", "identifier": "private"},
            arguments={"document_id": "private"},
        )
        result = self.executor(entry).execute(
            value, authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.handler.assert_not_called()

    def test_changed_tool_revision_cannot_use_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        spec = ToolSpec("documents", "v2", frozenset({"read"}), DocumentArguments, resolve_resource)
        result = self.executor(spec=spec).execute(
            request(tool_revision="v2"), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.handler.assert_not_called()

    def test_other_authenticated_scope_cannot_use_approval(self) -> None:
        entry = rule("REQUIRE_APPROVAL", scopes=["*"])
        reference = self.pending(self.executor(entry))
        self.grant(reference)
        verifier = Mock()
        verifier.verify.return_value = AgentIdentity(agent_id="reader", scope="other")
        value = request(agent={"agent_id": "reader", "scope": "other"})
        result = self.executor(entry, identity_verifier=verifier).execute(
            value, authentication=object(), approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.WRONG_SCOPE)
        self.handler.assert_not_called()

    def test_changed_registered_tool_identity_cannot_use_approval(self) -> None:
        entry = rule("REQUIRE_APPROVAL", tools=["*"])
        reference = self.pending(self.executor(entry))
        self.grant(reference)
        spec = ToolSpec(
            "other-tool", "v1", frozenset({"read"}), DocumentArguments, resolve_resource
        )
        result = self.executor(entry, spec=spec).execute(
            request(tool="other-tool"), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.handler.assert_not_called()

    def test_changed_effective_default_invalidates_approval(self) -> None:
        from pydantic import Field

        from aegis import ToolArguments

        values = iter(("read", "write"))

        class Arguments(ToolArguments):
            document_id: str
            mode: str = Field(default_factory=lambda: next(values))

        spec = ToolSpec("documents", "v1", frozenset({"read"}), Arguments, resolve_resource)
        executor = self.executor(spec=spec)
        reference = self.pending(executor)
        self.grant(reference)
        result = executor.execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.handler.assert_not_called()

    def test_original_mutation_during_consumption_cannot_change_execution(self) -> None:
        reference = self.pending()
        self.grant(reference)
        raw = request()
        original = self.journal._commit

        def mutate(connection):
            original(connection)
            raw["arguments"]["document_id"] = "private"
            raw["action"] = "write"

        with patch.object(self.journal, "_commit", side_effect=mutate):
            result = self.executor().execute(
                raw, authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        effective = self.handler.call_args.args[0]
        self.assertEqual(effective.action, "read")
        self.assertEqual(effective.arguments["document_id"], "public")

    def test_approved_policy_and_handler_use_identical_frozen_snapshot(self) -> None:
        from aegis.policy.engine import _matches

        reference = self.pending()
        self.grant(reference)
        with patch("aegis.policy.engine._matches", wraps=_matches) as matcher:
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.status, ExecutionStatus.SUCCEEDED)
        self.assertIs(matcher.call_args.args[1], self.handler.call_args.args[0])

    def test_expiration_during_binding_work_blocks_before_state_update(self) -> None:
        from aegis.approval.binding import request_binding

        reference = self.pending()
        review = self.grant(reference)
        clock = {"wall": review.expires_at_ns - 1}

        def bind(*args):
            result = request_binding(*args)
            clock["wall"] = review.expires_at_ns
            return result

        with (
            patch("aegis.approval.service.time.time_ns", side_effect=lambda: clock["wall"]),
            patch("aegis.approval.service.request_binding", side_effect=bind),
        ):
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.approval_reason, ApprovalCode.EXPIRED)
        self.handler.assert_not_called()

    def test_supplied_reference_without_authority_does_not_execute(self) -> None:
        reference = self.pending()
        self.grant(reference)
        result = self.executor(approval_authority=None).execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.NOT_CONFIGURED)
        self.handler.assert_not_called()

    def test_authority_journal_and_audience_configuration_must_match(self) -> None:
        other = self.new_authority(audience="other-host")
        with self.assertRaisesRegex(ValueError, "APPROVAL_AUTHORITY_CONFIGURATION_MISMATCH"):
            self.executor(approval_authority=other)
        reopened = type(self.journal)(self.path)
        other = self.new_authority(journal=reopened)
        with self.assertRaisesRegex(ValueError, "APPROVAL_AUTHORITY_CONFIGURATION_MISMATCH"):
            self.executor(approval_authority=other)
        self.handler.assert_not_called()

    def test_changed_registered_action_cannot_use_approval(self) -> None:
        entry = rule("REQUIRE_APPROVAL", actions=["read", "write"])
        reference = self.pending(self.executor(entry))
        self.grant(reference)
        result = self.executor(entry).execute(
            request(action="write"), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.handler.assert_not_called()

    def test_policy_digest_change_blocks_even_when_effect_stays_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        result = self.executor(rule("REQUIRE_APPROVAL", rule_id="changed-policy")).execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.BINDING_MISMATCH)
        self.assertEqual(self.stored_state(reference), "APPROVED")
        self.handler.assert_not_called()

    def test_explicit_deny_always_overrides_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        executor = self.executor(rule("REQUIRE_APPROVAL", "r"), rule("DENY", "d"))
        result = executor.execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.authorization.reason, ReasonCode.EXPLICIT_DENY)
        self.assertEqual(self.stored_state(reference), "APPROVED")
        self.handler.assert_not_called()

    def test_policy_change_to_allow_does_not_ignore_supplied_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        result = self.executor(rule("ALLOW")).execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.status, ExecutionStatus.BLOCKED)
        self.assertEqual(result.approval_reason, ApprovalCode.POLICY_CHANGED)
        self.handler.assert_not_called()

    def test_policy_failure_never_consumes_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        with patch("aegis.policy.engine._matches", side_effect=RuntimeError("policy-secret")):
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.authorization.reason, ReasonCode.INTERNAL_ERROR)
        self.assertEqual(self.stored_state(reference), "APPROVED")
        self.handler.assert_not_called()

    def test_consumed_reference_cannot_be_replayed(self) -> None:
        reference = self.pending()
        self.grant(reference)
        executor = self.executor()
        self.assertEqual(
            executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            ).status,
            ExecutionStatus.SUCCEEDED,
        )
        result = executor.execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.approval_reason, ApprovalCode.CONSUMED)
        self.handler.assert_called_once()

    def test_concurrent_replay_across_executors_admits_exactly_once(self) -> None:
        reference = self.pending()
        self.grant(reference)
        executors = [self.executor() for _ in range(8)]
        barrier = threading.Barrier(8)
        visible_admissions = []

        def observe_admission(context):
            visible_admissions.extend(
                event.attempt_id
                for event in self.journal.read_events()
                if event.kind is EventKind.ADMISSION
            )

        self.handler.side_effect = observe_admission

        def submit(executor):
            barrier.wait(timeout=10)
            return executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(submit, executors))
        outcomes = [(r.status, r.reason, r.approval_reason) for r in results]
        winners = [r.attempt_id for r in results if r.status is ExecutionStatus.SUCCEEDED]
        self.assertEqual(len(winners), 1, outcomes)
        self.assertEqual(visible_admissions, winners)
        blocked = [r for r in results if r.status is ExecutionStatus.BLOCKED]
        self.assertEqual(len(blocked), 7, outcomes)
        for result in blocked:
            self.assertEqual(result.reason, ExecutionReason.INVALID_APPROVAL, outcomes)
            self.assertEqual(result.approval_reason, ApprovalCode.CONSUMED, outcomes)
        self.handler.assert_called_once()
        events = self.journal.read_events()
        for kind in (EventKind.APPROVAL_CONSUMED, EventKind.ADMISSION):
            self.assertEqual([e.attempt_id for e in events if e.kind is kind], winners)
        self.assertCountEqual(
            [e.attempt_id for e in events if e.kind is EventKind.AUTHORIZATION_BLOCKED],
            [r.attempt_id for r in blocked],
        )

    def test_writer_contention_before_and_after_approval_consumption(self) -> None:
        reference = self.pending()
        self.grant(reference)
        executor = self.executor()

        def submit():
            return executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )

        def submit_while_locked():
            before = self.journal.read_events()
            with closing(sqlite3.connect(self.path)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                result = submit()
            self.assertEqual(result.status, ExecutionStatus.BLOCKED)
            self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
            self.assertEqual(result.approval_reason, ApprovalCode.STORAGE_UNAVAILABLE)
            self.assertEqual(self.journal.read_events(), before)

        submit_while_locked()
        self.handler.assert_not_called()
        self.assertEqual(self.stored_state(reference), "APPROVED")
        winner = submit()
        self.assertEqual(winner.status, ExecutionStatus.SUCCEEDED)
        submit_while_locked()
        replay = submit()
        self.assertEqual(replay.status, ExecutionStatus.BLOCKED)
        self.assertEqual(replay.approval_reason, ApprovalCode.CONSUMED)
        self.handler.assert_called_once()
        self.assertEqual(self.stored_state(reference), "CONSUMED")
        events = self.journal.read_events()
        for kind in (EventKind.APPROVAL_CONSUMED, EventKind.ADMISSION):
            self.assertEqual([e.attempt_id for e in events if e.kind is kind], [winner.attempt_id])

    def test_failed_consumption_commit_rolls_back_all_state(self) -> None:
        reference = self.pending()
        self.grant(reference)
        executor = self.executor()
        before = self.journal.read_events()
        with patch.object(self.journal, "_commit", side_effect=sqlite3.OperationalError("secret")):
            result = executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.assertEqual(self.stored_state(reference), "APPROVED")
        self.assertEqual(self.journal.read_events(), before)
        self.handler.assert_not_called()
        self.assertEqual(
            executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            ).status,
            ExecutionStatus.SUCCEEDED,
        )
        self.handler.assert_called_once()

    def test_failed_consumption_or_admission_insert_rolls_back_both(self) -> None:
        for failure_kind in (EventKind.APPROVAL_CONSUMED, EventKind.ADMISSION):
            reference = self.pending()
            self.grant(reference)
            before = self.journal.read_events()
            original = self.journal._append_in_transaction

            def fault(connection, event, original=original, failure_kind=failure_kind):
                receipt = original(connection, event)
                if event.kind is failure_kind:
                    raise sqlite3.OperationalError("audit-secret")
                return receipt

            with patch.object(self.journal, "_append_in_transaction", side_effect=fault):
                result = self.executor().execute(
                    request(), authentication=AUTHENTICATION, approval_reference=reference
                )
            self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
            self.assertEqual(self.stored_state(reference), "APPROVED")
            self.assertEqual(self.journal.read_events(), before)
            self.handler.assert_not_called()

    def test_ambiguous_admission_commit_burns_approval_without_invoking(self) -> None:
        reference = self.pending()
        self.grant(reference)

        def ambiguous(connection):
            connection.commit()
            raise sqlite3.OperationalError("acknowledgement-secret")

        with patch.object(self.journal, "_commit", side_effect=ambiguous):
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.assertEqual(self.stored_state(reference), "CONSUMED")
        replay = self.executor().execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(replay.approval_reason, ApprovalCode.CONSUMED)
        self.handler.assert_not_called()

    def test_database_connection_failure_blocks_approved_execution(self) -> None:
        reference = self.pending()
        self.grant(reference)
        with patch.object(
            self.journal, "_connect", side_effect=sqlite3.OperationalError("secret-path")
        ):
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.handler.assert_not_called()

    def test_database_lock_blocks_approved_execution(self) -> None:
        reference = self.pending()
        self.grant(reference)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("BEGIN EXCLUSIVE")
            result = self.executor().execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
            connection.rollback()
        self.assertEqual(result.reason, ExecutionReason.AUDIT_UNAVAILABLE)
        self.assertEqual(self.stored_state(reference), "APPROVED")
        self.handler.assert_not_called()

    def test_outcome_logging_failure_never_rearms_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        calls = 0

        def fail_outcome(connection):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise sqlite3.OperationalError("outcome-secret")
            connection.commit()

        executor = self.executor()
        with patch.object(self.journal, "_commit", side_effect=fail_outcome):
            result = executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )
        self.assertEqual(result.status, ExecutionStatus.OUTCOME_UNCERTAIN)
        self.assertTrue(result.approval_used)
        self.assertIsNone(result.output)
        self.assertEqual(self.stored_state(reference), "CONSUMED")
        self.assertEqual(
            executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            ).approval_reason,
            ApprovalCode.CONSUMED,
        )
        self.handler.assert_called_once()

    def test_tool_exception_never_rearms_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        self.handler.side_effect = RuntimeError("tool-exception-SENTINEL")
        executor = self.executor()
        result = executor.execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        self.assertEqual(result.status, ExecutionStatus.TOOL_FAILED)
        self.assertEqual(self.stored_state(reference), "CONSUMED")
        self.assertEqual(
            executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            ).approval_reason,
            ApprovalCode.CONSUMED,
        )
        self.handler.assert_called_once()
        self.assertNotIn("tool-exception-SENTINEL", self.journal.export_jsonl())

    def test_process_interruption_never_rearms_approval(self) -> None:
        reference = self.pending()
        self.grant(reference)
        self.handler.side_effect = KeyboardInterrupt()
        executor = self.executor()
        with self.assertRaises(KeyboardInterrupt):
            executor.execute(request(), authentication=AUTHENTICATION, approval_reference=reference)
        self.assertEqual(self.journal.read_events()[-1].kind, EventKind.TOOL_INTERRUPTED)
        self.assertEqual(
            executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            ).approval_reason,
            ApprovalCode.CONSUMED,
        )
        self.handler.assert_called_once()

    def test_cancel_and_consume_race_has_one_terminal_winner(self) -> None:
        reference = self.pending()
        review = self.grant(reference)
        barrier = threading.Barrier(2)
        executor = self.executor()

        def cancel():
            barrier.wait(timeout=10)
            return self.authority.cancel(
                reference, expected_binding=review.binding, authentication=OPERATOR_AUTH
            )

        def consume():
            barrier.wait(timeout=10)
            return executor.execute(
                request(), authentication=AUTHENTICATION, approval_reference=reference
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            cancel_future, consume_future = pool.submit(cancel), pool.submit(consume)
            cancelled, executed = cancel_future.result(), consume_future.result()
        state = self.stored_state(reference)
        self.assertIn(state, ("CANCELLED", "CONSUMED"))
        if state == "CANCELLED":
            self.handler.assert_not_called()
            self.assertEqual(executed.approval_reason, ApprovalCode.CANCELLED)
        else:
            self.handler.assert_called_once()
            self.assertEqual(cancelled.state, ApprovalState.CONSUMED)

    def test_public_append_cannot_separate_consumption_and_admission(self) -> None:
        reference = self.pending()
        self.grant(reference)
        self.executor().execute(
            request(), authentication=AUTHENTICATION, approval_reference=reference
        )
        for event in self.journal.read_events():
            if event.kind is EventKind.APPROVAL_CONSUMED or event.reason is ApprovalCode.VALIDATED:
                with self.assertRaises(AuditPersistenceError):
                    self.journal.append(event)
