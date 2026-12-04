"""Local synthetic approval fixture. No HTTP API or production identity provider."""

import json
from pathlib import Path

from evaluate_policy import ExampleHostVerifier, ReadArguments, resolve_resource
from guarded_execution import synthetic_read

from aegis import (
    ApprovalAuthority,
    ApprovalReview,
    ApproverIdentity,
    ExecutableToolRegistry,
    GuardedExecutor,
    SQLiteAuditJournal,
    ToolBinding,
    ToolSpec,
    load_policy,
)


class ExampleHumanVerifier:
    """Fixture only: the host separately establishes a human session."""

    def __init__(self, session: object) -> None:
        self._session = session

    def verify(self, authentication: object) -> ApproverIdentity | None:
        if authentication is self._session:
            return ApproverIdentity(approver_id="human-reviewer", scope="demo")
        return None


def main() -> None:
    workspace = Path(__file__).resolve().parents[1]
    directory = workspace / ".verification"
    directory.mkdir(exist_ok=True)
    journal = SQLiteAuditJournal(directory / "example-approval.sqlite3")
    base = load_policy((workspace / "examples/policies/read_only.yaml").read_bytes())
    policy_data = base.model_dump(mode="json")
    policy_data["rules"][0]["effect"] = "REQUIRE_APPROVAL"
    policy = load_policy(json.dumps(policy_data))
    registry = ExecutableToolRegistry(
        [
            ToolBinding(
                ToolSpec("documents", "v1", frozenset({"read"}), ReadArguments, resolve_resource),
                synthetic_read,
            )
        ]
    )
    agent_session, human_session = object(), object()
    authority = ApprovalAuthority(
        journal=journal,
        audience="local-example",
        approver_verifier=ExampleHumanVerifier(human_session),
        allowed_approvers=frozenset({ApproverIdentity(approver_id="human-reviewer", scope="demo")}),
    )
    executor = GuardedExecutor(
        policy,
        registry=registry,
        journal=journal,
        audience="local-example",
        identity_verifier=ExampleHostVerifier(agent_session),
        approval_authority=authority,
    )
    request = {
        "request_id": "example-approval",
        "audience": "local-example",
        "agent": {"agent_id": "reader", "scope": "demo"},
        "tool": "documents",
        "tool_revision": "v1",
        "action": "read",
        "resource": {"kind": "document", "identifier": "public"},
        "arguments": {"document_id": "public"},
    }
    pending = executor.execute(request, authentication=agent_session)
    reference = pending.approval_reference
    assert reference is not None
    review = authority.review(reference, authentication=human_session)
    assert isinstance(review, ApprovalReview)
    # A real host presents review.request on a trusted human review surface and
    # calls approve only after the authenticated human explicitly confirms it.
    # This self-contained fixture supplies that separate host action directly.
    approved = authority.approve(
        reference, expected_binding=review.binding, authentication=human_session
    )
    executed = executor.execute(request, authentication=agent_session, approval_reference=reference)
    replay = executor.execute(request, authentication=agent_session, approval_reference=reference)
    print("pending:", pending.status.value, pending.reason.value)
    print("human action:", approved.state.value)
    print("execution:", executed.status.value, "approval_used:", executed.approval_used)
    print("replay:", replay.status.value, replay.approval_reason)


if __name__ == "__main__":
    main()
